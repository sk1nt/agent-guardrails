package miner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agent-guardrails/internal/policy"
)

func writeJSONL(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func ompMessageLine(t *testing.T, items ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"type": "message",
		"message": map[string]any{
			"role":    "assistant",
			"content": items,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func toolCall(name string, args map[string]any) map[string]any {
	return map[string]any{"type": "toolCall", "name": name, "arguments": args}
}

func TestMineAGYAndOMP(t *testing.T) {
	home := t.TempDir()
	agyDir := filepath.Join(home, "agy")
	ompDir := filepath.Join(home, "omp")

	agyWS := filepath.Join(agyDir, "ws1", ".system_generated", "logs")
	writeJSONL(t, filepath.Join(agyWS, "transcript.jsonl"),
		`{"type":"USER_INPUT","workspace":"`+filepath.Join(home, "projects", "myrepo")+`"}`,
		`{"type":"PLANNER_RESPONSE","tool_calls":[`+
			`{"name":"read_file","args":{"Path":"`+filepath.Join(home, "projects", "myrepo", "src", "main.go")+`"},"created_at":"2026-12-01T10:00:00Z"},`+
			`{"name":"write_file","args":{"TargetFile":"`+filepath.Join(home, "projects", "myrepo", "src", "main.go")+`"},"created_at":"2026-12-01T10:01:00Z"},`+
			`{"name":"run_command","args":{"CommandLine":"git status"},"created_at":"2026-12-01T10:02:00Z"}]}`,
	)

	ompFile := filepath.Join(ompDir, "s1", "session.jsonl")
	writeJSONL(t, ompFile,
		`{"type":"session","cwd":"`+filepath.Join(home, "projects", "myrepo", "sub", "dir")+`","timestamp":"2026-12-02T09:00:00Z"}`,
		ompMessageLine(t,
			toolCall("read", map[string]any{"path": filepath.Join(home, "projects", "myrepo", "AGENTS.md")}),
			toolCall("bash", map[string]any{"command": "cargo test"}),
		),
	)

	rep, err := Mine(context.Background(), Options{
		AGYDir: agyDir, OMPDir: ompDir, Home: home, Workers: 2,
	}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}

	if rep.AGYSessions != 1 || rep.OMPSessions != 1 {
		t.Errorf("sessions: agy=%d omp=%d, want 1/1", rep.AGYSessions, rep.OMPSessions)
	}
	if rep.TotalToolCalls != 5 {
		t.Errorf("total tool calls = %d, want 5", rep.TotalToolCalls)
	}
	if rep.ToolCounts["read_file"] != 1 || rep.ToolCounts["write_file"] != 1 ||
		rep.ToolCounts["run_command"] != 1 || rep.ToolCounts["read"] != 1 || rep.ToolCounts["bash"] != 1 {
		t.Errorf("tool counts = %v", rep.ToolCounts)
	}
	if rep.CommandHeads["git"] != 1 || rep.CommandHeads["cargo"] != 1 {
		t.Errorf("command heads = %v", rep.CommandHeads)
	}
	mainGo := filepath.Join(home, "projects", "myrepo", "src", "main.go")
	if rep.WriteRoots[mainGo] != 1 {
		t.Errorf("write roots = %v, want %s:1", rep.WriteRoots, mainGo)
	}
	if rep.ReadRoots[mainGo] != 1 || rep.ReadRoots[filepath.Join(home, "projects", "myrepo", "AGENTS.md")] != 1 {
		t.Errorf("read roots = %v", rep.ReadRoots)
	}

	// Workspace normalization: deep cwd collapses to the repo root.
	ws := rep.Workspaces[filepath.Join(home, "projects", "myrepo")]
	if ws.Sessions != 2 {
		t.Errorf("workspace sessions = %d, want 2", ws.Sessions)
	}
	if ws.ToolCalls != 5 {
		t.Errorf("workspace tool calls = %d, want 5", ws.ToolCalls)
	}
	if ws.CommandCounts["git"] != 1 || ws.CommandCounts["cargo"] != 1 {
		t.Errorf("workspace command counts = %v", ws.CommandCounts)
	}
	if len(ws.WriteRoots) != 1 || ws.WriteRoots[0] != mainGo {
		t.Errorf("workspace write roots = %v", ws.WriteRoots)
	}
	if ws.LastSeen != "2026-12-02T09:00:00Z" {
		t.Errorf("workspace last seen = %q", ws.LastSeen)
	}
}

func TestMalformedLineTolerance(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	huge := `{"type":"message","pad":"` + strings.Repeat("a", 17*1024*1024) + `"}` // valid JSON, > 16MB line
	writeJSONL(t, filepath.Join(ompDir, "s.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "proj")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		`{{{not json`,
		huge,
		ompMessageLine(t, toolCall("bash", map[string]any{"command": "echo ok"})),
	)

	rep, err := Mine(context.Background(), Options{OMPDir: ompDir, Home: home, Workers: 1}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.CorruptLinesSkipped != 2 {
		t.Errorf("corrupt skipped = %d, want 2 (malformed + huge)", rep.CorruptLinesSkipped)
	}
	if rep.TotalToolCalls != 1 {
		t.Errorf("total tool calls = %d, want 1 (valid line after skips)", rep.TotalToolCalls)
	}
	if rep.CommandHeads["echo"] != 1 {
		t.Errorf("command heads = %v", rep.CommandHeads)
	}
}

func TestSensitiveOmission(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	legal := filepath.Join(home, "projects", "legal", "doc.md")
	sshKey := filepath.Join(home, ".ssh", "id_rsa")
	writeJSONL(t, filepath.Join(ompDir, "s.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "proj")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		ompMessageLine(t,
			toolCall("write", map[string]any{"path": legal}),
			toolCall("read", map[string]any{"file_path": sshKey}),
			toolCall("bash", map[string]any{"command": "cat ~/.ssh/id_rsa"}),
			toolCall("bash", map[string]any{"command": "ls /tmp"}),
		),
	)

	rep, err := Mine(context.Background(), Options{OMPDir: ompDir, Home: home, Workers: 1}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.SensitiveHits != 3 {
		t.Errorf("sensitive hits = %d, want 3", rep.SensitiveHits)
	}
	for _, m := range []map[string]int{rep.WriteRoots, rep.ReadRoots, rep.CommandHeads} {
		for k := range m {
			if strings.Contains(k, "legal") || strings.Contains(k, ".ssh") {
				t.Errorf("leak into map: %q", k)
			}
		}
	}
	for root := range rep.Workspaces {
		if strings.Contains(root, "legal") || strings.Contains(root, ".ssh") {
			t.Errorf("leak into workspaces: %q", root)
		}
	}
	if rep.CommandHeads["cat"] != 0 {
		t.Errorf("sensitive command recorded: %v", rep.CommandHeads)
	}
	if rep.CommandHeads["ls"] != 1 {
		t.Errorf("non-sensitive command lost: %v", rep.CommandHeads)
	}
	for _, r := range rep.CandidateRules {
		for _, pp := range r.PathPrefixes {
			if strings.Contains(pp, "legal") || strings.Contains(pp, ".ssh") {
				t.Errorf("leak into candidate rule %s: %q", r.ID, pp)
			}
		}
	}
}

func TestSynthesizeCandidates(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	// A root outside any tmp tree: the ephemeral-workspace filter keeps it.
	wsRoot := "/srv/myrepo"
	for i := range 6 {
		writeJSONL(t, filepath.Join(ompDir, "s", strings.Repeat("x", i+1)+".jsonl"),
			`{"type":"session","cwd":"`+wsRoot+`","timestamp":"2026-12-0`+string(rune('1'+i))+`T00:00:00Z"}`,
			ompMessageLine(t,
				toolCall("bash", map[string]any{"command": "systemctl restart nginx"}),
				toolCall("write", map[string]any{"path": filepath.Join(wsRoot, "f.go")}),
			),
		)
	}

	rep, err := Mine(context.Background(), Options{OMPDir: ompDir, Home: home, Workers: 4}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.CandidateRules) == 0 {
		t.Fatal("no candidate rules synthesized")
	}

	var wsRule, riskRule *policy.Rule
	for i := range rep.CandidateRules {
		r := &rep.CandidateRules[i]
		switch r.Category {
		case "workspace-scope":
			wsRule = r
		case "command-risk":
			if r.ID == "audit-risk-systemctl" {
				riskRule = r
			}
		}
	}
	if wsRule == nil {
		t.Fatal("no workspace-scope rule")
	}
	if wsRule.Mode != "audit" || wsRule.Action != "allow" {
		t.Errorf("ws rule mode/action = %s/%s", wsRule.Mode, wsRule.Action)
	}
	if wsRule.Evidence == nil || wsRule.Evidence.Sessions != 6 || wsRule.Evidence.Calls != 12 {
		t.Errorf("ws evidence = %+v", wsRule.Evidence)
	}
	if wsRule.Evidence.SampleWorkspaces[0] != wsRoot {
		t.Errorf("ws sample = %v", wsRule.Evidence.SampleWorkspaces)
	}
	if riskRule == nil {
		t.Fatal("no systemctl risk rule")
	}
	if riskRule.Mode != "audit" || riskRule.Action != "ask" {
		t.Errorf("risk rule mode/action = %s/%s", riskRule.Mode, riskRule.Action)
	}
	if riskRule.Evidence == nil || riskRule.Evidence.Calls != 6 || riskRule.Evidence.Sessions != 6 {
		t.Errorf("risk evidence = %+v", riskRule.Evidence)
	}

	// Dedup: re-synthesize against a policy that already carries every ID.
	existing := policy.Policy{HardGates: rep.CandidateRules}
	again := SynthesizeCandidates(rep, existing)
	if len(again) != 0 {
		t.Errorf("dedup failed: %d rules remain", len(again))
	}
}

func TestLLMSummary(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	keyFile := filepath.Join(home, "key")
	if err := os.WriteFile(keyFile, []byte("testkey\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeJSONL(t, filepath.Join(ompDir, "s.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "proj")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		ompMessageLine(t,
			toolCall("read", map[string]any{"path": filepath.Join(home, "projects", "legal", "x.md")}),
			toolCall("bash", map[string]any{"command": "git status"}),
		),
	)

	var gotPath, gotAuth, gotModel string
	var gotPrompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		gotModel, _ = body["model"].(string)
		msgs, _ := body["messages"].([]any)
		if len(msgs) > 0 {
			m, _ := msgs[0].(map[string]any)
			gotPrompt, _ = m["content"].(string)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"choices":[{"message":{"content":"SUMMARY"}}]}`))
	}))
	defer srv.Close()

	rep, err := Mine(context.Background(), Options{
		OMPDir: ompDir, Home: home, Workers: 1,
		EnableLLM: true, BasaltURL: srv.URL, BasaltKeyFile: keyFile,
	}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.LLMSummary != "SUMMARY" {
		t.Errorf("llm summary = %q, error = %q", rep.LLMSummary, rep.LLMError)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "Bearer testkey" {
		t.Errorf("auth = %q", gotAuth)
	}
	if gotModel != "qwen4-35b-a3b" {
		t.Errorf("model = %q", gotModel)
	}
	if !strings.Contains(gotPrompt, "AGY sessions") {
		t.Errorf("prompt missing aggregates: %q", gotPrompt)
	}
	if strings.Contains(gotPrompt, "legal") || strings.Contains(gotPrompt, ".ssh") {
		t.Errorf("prompt leaks sensitive paths: %q", gotPrompt)
	}
}

func TestLLMErrorNonFatal(t *testing.T) {
	home := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	rep, err := Mine(context.Background(), Options{
		Home: home, EnableLLM: true, BasaltURL: srv.URL,
	}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.LLMError == "" {
		t.Error("expected non-fatal LLM error recorded")
	}
	if rep.LLMSummary != "" {
		t.Errorf("summary set on error: %q", rep.LLMSummary)
	}
}

func TestCommandHeadsCreditAndRiskyRule(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	writeJSONL(t, filepath.Join(ompDir, "s1", "session.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "projects", "repo")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		ompMessageLine(t, toolCall("bash", map[string]any{"command": "cd /repo && systemctl status foo"})),
	)

	rep, err := Mine(context.Background(), Options{
		OMPDir: ompDir, Home: home, Workers: 1,
	}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.CommandHeads["systemctl"] != 1 {
		t.Errorf("command heads = %v, want systemctl:1", rep.CommandHeads)
	}
	var found bool
	for _, r := range rep.CandidateRules {
		if r.ID == "audit-risk-systemctl" {
			found = true
		}
	}
	if !found {
		t.Errorf("candidate rules missing audit-risk-systemctl: %+v", rep.CandidateRules)
	}
}

func TestCommandHeadsMultipleCredited(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	writeJSONL(t, filepath.Join(ompDir, "s1", "session.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "projects", "repo")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		ompMessageLine(t, toolCall("bash", map[string]any{"command": "git status && systemctl restart foo"})),
	)

	rep, err := Mine(context.Background(), Options{
		OMPDir: ompDir, Home: home, Workers: 1,
	}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.CommandHeads["git"] != 1 || rep.CommandHeads["systemctl"] != 1 {
		t.Errorf("command heads = %v, want git:1 and systemctl:1", rep.CommandHeads)
	}
}

func TestSynthesizeCandidatesSkipsEphemeralWorkspaces(t *testing.T) {
	// Synthetic home: SynthesizeCandidates never touches the filesystem.
	home := "/home/test"
	ws := func(root string) WorkspaceStats {
		return WorkspaceStats{Root: root, Sessions: 6, ToolCalls: 10}
	}
	proj := home + "/projects/foo"
	rep := MineReport{Workspaces: map[string]WorkspaceStats{
		"/tmp":          ws("/tmp"),
		"/tmp/orchtest": ws("/tmp/orchtest"),
		home + "/tmp/x": ws(home + "/tmp/x"),
		home + "/tmp":   ws(home + "/tmp"),
		"/var/tmp":      ws("/var/tmp"),
		"/var/tmp/sub":  ws("/var/tmp/sub"),
		"/dev/shm":      ws("/dev/shm"),
		"/dev/shm/sub":  ws("/dev/shm/sub"),
		proj:            ws(proj),
	}}

	rules := SynthesizeCandidates(rep, policy.Policy{})
	var roots []string
	for _, r := range rules {
		if r.Category == "workspace-scope" {
			roots = append(roots, r.PathPrefixes...)
		}
	}
	if len(roots) != 1 || roots[0] != proj {
		t.Errorf("workspace baselines = %v, want [%s]", roots, proj)
	}
}
func TestRiskyClassesSurviveTop30Truncation(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	// 40 dummy heads at 10 calls each push the single-call risky heads out of
	// finalize()'s top-30 CommandHeads truncation; riskyCalls must still
	// credit them so the audit rules survive.
	var items []map[string]any
	for i := range 40 {
		for j := range 10 {
			items = append(items, toolCall("bash",
				map[string]any{"command": fmt.Sprintf("dummy%02d arg%d", i, j)}))
		}
	}
	items = append(items,
		toolCall("bash", map[string]any{"command": "docker run img"}),
		toolCall("bash", map[string]any{"command": "apt install pkg"}),
		toolCall("bash", map[string]any{"command": "pip install pkg"}),
		toolCall("bash", map[string]any{"command": "chmod 755 f"}),
	)
	writeJSONL(t, filepath.Join(ompDir, "s.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "proj")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		ompMessageLine(t, items...),
	)

	rep, err := Mine(context.Background(), Options{OMPDir: ompDir, Home: home, Workers: 1}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.CommandHeads) != 30 {
		t.Errorf("command heads not truncated to 30: %d", len(rep.CommandHeads))
	}
	want := map[string]string{
		"audit-risk-docker": "docker run",
		"audit-risk-apt":    "apt install",
		"audit-risk-pip":    "pip install",
		"audit-risk-perms":  "chmod",
	}
	got := map[string][]string{}
	for _, r := range rep.CandidateRules {
		if strings.HasPrefix(r.ID, "audit-risk-") {
			got[r.ID] = r.CommandPatterns
		}
	}
	for id, pat := range want {
		pats, ok := got[id]
		if !ok {
			t.Errorf("missing %s (truncation bug?)", id)
			continue
		}
		if !slices.Contains(pats, pat) {
			t.Errorf("%s patterns %v missing %q", id, pats, pat)
		}
	}
}

func TestRiskyMutatingVsReadOnlyEvaluation(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	writeJSONL(t, filepath.Join(ompDir, "s.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "proj")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		ompMessageLine(t,
			toolCall("bash", map[string]any{"command": "uv pip install requests"}),
			toolCall("bash", map[string]any{"command": "docker compose up -d"}),
		),
	)

	rep, err := Mine(context.Background(), Options{OMPDir: ompDir, Home: home, Workers: 1}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]policy.Rule{}
	for _, r := range SynthesizeCandidates(rep, policy.Policy{}) {
		if r.ID == "audit-risk-pip" || r.ID == "audit-risk-docker" {
			byID[r.ID] = r
		}
	}
	pipRule, ok := byID["audit-risk-pip"]
	if !ok {
		t.Fatal("synthesized rules missing audit-risk-pip")
	}
	dockerRule, ok := byID["audit-risk-docker"]
	if !ok {
		t.Fatal("synthesized rules missing audit-risk-docker")
	}

	// The narrowing itself: bare multi-operation group patterns must be gone.
	for _, bare := range []string{"uv pip", "uv tool"} {
		if slices.Contains(pipRule.CommandPatterns, bare) {
			t.Errorf("audit-risk-pip still carries broad pattern %q: %v", bare, pipRule.CommandPatterns)
		}
	}
	for _, bare := range []string{"docker compose", "docker network", "docker volume", "docker system"} {
		if slices.Contains(dockerRule.CommandPatterns, bare) {
			t.Errorf("audit-risk-docker still carries broad pattern %q: %v", bare, dockerRule.CommandPatterns)
		}
	}

	p := policy.Policy{LearnedRules: []policy.Rule{pipRule, dockerRule}}
	evaluate := func(cmd string) policy.CheckDecision {
		return policy.Evaluate(p, policy.CheckRequest{
			ToolName: "bash",
			Args:     map[string]any{"command": cmd},
		}, home)
	}

	mutating := []string{
		"uv pip install requests",
		"uv tool install ruff",
		"docker compose -f dc.yml up -d",
		"docker volume create myvol",
		"docker network rm mynet",
		"docker system prune -f",
	}
	for _, cmd := range mutating {
		d := evaluate(cmd)
		if d.RuleID != "audit-risk-pip" && d.RuleID != "audit-risk-docker" {
			t.Errorf("mutating command %q matched no risky rule: %+v", cmd, d)
		}
	}

	readOnly := []string{
		"uv pip list",
		"uv tool list",
		"docker ps",
		"docker volume ls",
		"docker network ls",
		"docker system df",
		"docker compose ps",
		"docker compose logs",
	}
	for _, cmd := range readOnly {
		d := evaluate(cmd)
		if d.RuleID != "" {
			t.Errorf("read-only command %q matched %s: %+v", cmd, d.RuleID, d)
		}
	}
}

func TestMineOMPEditPathsAndSensitiveOmission(t *testing.T) {
	home := t.TempDir()
	ompDir := filepath.Join(home, "omp")
	writeJSONL(t, filepath.Join(ompDir, "s.jsonl"),
		`{"type":"session","cwd":"`+filepath.Join(home, "projects", "myrepo")+`","timestamp":"2026-12-01T00:00:00Z"}`,
		ompMessageLine(t,
			toolCall("edit", map[string]any{"input": "@@:open ~/projects/myrepo/a.go\n@@:rep\nx\n"}),
			toolCall("edit", map[string]any{"input": "@@:open ~/projects/legal/secret.md\n@@:rep\ny\n"}),
		),
	)

	rep, err := Mine(context.Background(), Options{OMPDir: ompDir, Home: home, Workers: 1}, policy.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	aGo := filepath.Join(home, "projects", "myrepo", "a.go")
	if rep.WriteRoots[aGo] != 1 {
		t.Errorf("write roots = %v, want %s:1", rep.WriteRoots, aGo)
	}
	if rep.SensitiveHits != 1 {
		t.Errorf("sensitive hits = %d, want 1", rep.SensitiveHits)
	}
	for k := range rep.WriteRoots {
		if strings.Contains(k, "legal") {
			t.Errorf("sensitive path leaked into write roots: %q", k)
		}
	}
}

func TestSynthesizeWorkspaceBoundaryRule(t *testing.T) {
	home := "/home/test"
	proj := home + "/projects/foo"
	rep := MineReport{Workspaces: map[string]WorkspaceStats{
		proj: {Root: proj, Sessions: 6, ToolCalls: 10},
	}}
	findGuard := func(rules []policy.Rule) *policy.Rule {
		for i := range rules {
			if rules[i].ID == "guard-out-of-workspace-write" {
				return &rules[i]
			}
		}
		return nil
	}

	// Freshly synthesized baseline triggers the guard.
	guard := findGuard(SynthesizeCandidates(rep, policy.Policy{}))
	if guard == nil {
		t.Fatal("no guard-out-of-workspace-write with a fresh workspace baseline")
	}
	if guard.Category != "workspace-boundary" || guard.Action != "ask" || guard.Mode != "audit" {
		t.Errorf("guard fields = %s/%s/%s", guard.Category, guard.Action, guard.Mode)
	}
	if !slices.Equal(guard.PathPrefixes, []string{"~/scratch", "~/.gemini/antigravity-cli/brain"}) {
		t.Errorf("guard path prefixes = %v", guard.PathPrefixes)
	}

	// Pre-existing learned baseline also triggers it.
	if findGuard(SynthesizeCandidates(MineReport{}, policy.Policy{
		LearnedRules: []policy.Rule{{ID: "ws-baseline-foo", Category: "workspace-scope", Action: "allow"}},
	})) == nil {
		t.Error("no guard rule with a pre-existing workspace baseline")
	}

	// Deduplicated when already learned.
	if findGuard(SynthesizeCandidates(rep, policy.Policy{
		LearnedRules: []policy.Rule{{ID: "guard-out-of-workspace-write", Category: "workspace-boundary", Action: "ask"}},
	})) != nil {
		t.Error("guard rule not deduplicated against existing learned rules")
	}

	// No baseline at all: no guard.
	if findGuard(SynthesizeCandidates(MineReport{}, policy.Policy{})) != nil {
		t.Error("guard rule emitted without any workspace baseline")
	}
}
