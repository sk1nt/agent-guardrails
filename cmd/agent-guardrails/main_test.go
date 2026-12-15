package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agent-guardrails/internal/audit"
	"agent-guardrails/internal/policy"
)

// runCLI invokes run with the given args and stdin, capturing output.
func runCLI(t *testing.T, args []string, stdin string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestInit(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	policyPath := filepath.Join(home, "policy.json")

	code, out, _ := runCLI(t, []string{"init", "--policy", policyPath}, "")
	if code != 0 {
		t.Fatalf("init exit = %d, want 0 (stdout: %s)", code, out)
	}
	data, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	var p struct {
		Mode      string `json:"mode"`
		HardGates []struct {
			ID string `json:"id"`
		} `json:"hard_gates"`
	}
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	if p.Mode != "audit" {
		t.Errorf("mode = %q, want audit", p.Mode)
	}
	if len(p.HardGates) != 5 {
		t.Errorf("hard gates = %d, want 5", len(p.HardGates))
	}
	if !strings.Contains(out, "hard-legal-paths") || !strings.Contains(out, "mode: audit") {
		t.Errorf("init summary missing gates/mode: %s", out)
	}

	// Second init without --force must fail cleanly and leave the file untouched.
	before, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	code, _, errOut := runCLI(t, []string{"init", "--policy", policyPath}, "")
	if code == 0 {
		t.Errorf("init without --force exit = 0, want non-zero")
	}
	if !strings.Contains(errOut, "already exists") {
		t.Errorf("stderr = %q, want already-exists message", errOut)
	}
	after, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Error("policy file changed on second init without --force")
	}

	// --force overwrites.
	code, _, _ = runCLI(t, []string{"init", "--policy", policyPath, "--force"}, "")
	if code != 0 {
		t.Errorf("init --force exit = %d, want 0", code)
	}
}

func TestCheckAGY(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	eventsPath := filepath.Join(home, "events.jsonl")
	policyPath := filepath.Join(home, "policy.json") // missing -> default policy
	args := []string{"check", "--harness", "agy", "--policy", policyPath, "--events", eventsPath}

	// read_file into legal/ -> force_ask, strict two-key output.
	stdin := `{"toolCall":{"id":"t1","name":"read_file","args":{"AbsolutePath":"~/projects/legal/doc.md"}},"cwd":"` + home + `","conversationId":"conv-1","workspacePaths":["` + home + `"]}`
	code, out, errOut := runCLI(t, args, stdin)
	if code != 0 {
		t.Fatalf("check agy exit = %d (stderr: %s)", code, errOut)
	}
	var dec map[string]string
	if err := json.Unmarshal([]byte(out), &dec); err != nil {
		t.Fatalf("decode decision %q: %v", out, err)
	}
	if len(dec) != 2 {
		t.Errorf("decision keys = %v, want exactly [decision reason]", dec)
	}
	if dec["decision"] != "force_ask" {
		t.Errorf("decision = %q, want force_ask", dec["decision"])
	}
	if !strings.HasPrefix(dec["reason"], "[hard-legal-paths]") {
		t.Errorf("reason = %q, want [hard-legal-paths] prefix", dec["reason"])
	}

	// ls in a project with no paths -> strict allow.
	stdin = `{"toolCall":{"id":"t2","name":"ls","args":{}},"cwd":"` + home + `","conversationId":"conv-2"}`
	code, out, errOut = runCLI(t, args, stdin)
	if code != 0 {
		t.Fatalf("check agy ls exit = %d (stderr: %s)", code, errOut)
	}
	if strings.TrimSpace(out) != `{"decision":"allow"}` {
		t.Errorf("allow output = %q, want {\"decision\":\"allow\"}", out)
	}

	// Both decisions audited.
	data, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("events = %d lines, want 2", len(lines))
	}
	var ev audit.Event
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("parse event: %v", err)
	}
	if ev.Harness != "agy" || ev.Tool != "read_file" || ev.EffectiveDecision != "force_ask" || ev.SessionID != "conv-1" {
		t.Errorf("event = %+v, want agy/read_file/force_ask/conv-1", ev)
	}
}

func TestCheckOMP(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	eventsPath := filepath.Join(home, "events.jsonl")
	policyPath := filepath.Join(home, "policy.json")
	args := []string{"check", "--harness", "omp", "--policy", policyPath, "--events", eventsPath}

	decide := func(t *testing.T, stdin string) map[string]any {
		t.Helper()
		code, out, errOut := runCLI(t, args, stdin)
		if code != 0 {
			t.Fatalf("check omp exit = %d (stderr: %s)", code, errOut)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatalf("decode %q: %v", out, err)
		}
		want := map[string]bool{"decision": true, "effective_decision": true, "rule_id": true, "category": true, "reason": true, "audit_only": true}
		if len(m) != len(want) {
			t.Errorf("output keys = %d, want %d: %v", len(m), len(want), m)
		}
		for k := range want {
			if _, ok := m[k]; !ok {
				t.Errorf("missing key %q in %v", k, m)
			}
		}
		return m
	}

	// rm -rf ~ interactive -> force_ask.
	m := decide(t, `{"toolName":"bash","args":{"command":"rm -rf ~"},"cwd":"`+home+`","sessionId":"s1","interactive":true}`)
	if m["effective_decision"] != "force_ask" || m["decision"] != "force_ask" {
		t.Errorf("interactive rm ~ = %v, want force_ask", m)
	}
	if m["rule_id"] != "hard-catastrophic-rm" {
		t.Errorf("rule_id = %v, want hard-catastrophic-rm", m["rule_id"])
	}

	// rm -rf ~ non-interactive -> deny.
	m = decide(t, `{"toolName":"bash","args":{"command":"rm -rf ~"},"cwd":"`+home+`","sessionId":"s2","interactive":false}`)
	if m["effective_decision"] != "deny" {
		t.Errorf("non-interactive rm ~ = %v, want deny", m)
	}

	// rm -rf bin inside a project -> allow.
	proj := filepath.Join(home, "projects", "repo")
	if err := os.MkdirAll(proj, 0700); err != nil {
		t.Fatal(err)
	}
	m = decide(t, `{"toolName":"bash","args":{"command":"rm -rf bin"},"cwd":"`+proj+`","sessionId":"s3","interactive":true}`)
	if m["effective_decision"] != "allow" || m["decision"] != "allow" {
		t.Errorf("rm -rf bin = %v, want allow", m)
	}
}

func TestCheckAuditMatchedTargets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	eventsPath := filepath.Join(home, "events.jsonl")
	policyPath := filepath.Join(home, "policy.json")
	policyJSON := `{
	"version": 1,
	"mode": "audit",
	"hard_gates": [],
	"learned_rules": [
		{
			"id": "learned-curl",
			"category": "network",
			"action": "ask",
			"mode": "audit",
			"command_patterns": ["curl"],
			"reason": "curl seen in corpus"
		}
	]
}`
	if err := os.WriteFile(policyPath, []byte(policyJSON), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--harness", "omp", "--policy", policyPath, "--events", eventsPath}

	decide := func(t *testing.T, stdin string) map[string]any {
		t.Helper()
		code, out, errOut := runCLI(t, args, stdin)
		if code != 0 {
			t.Fatalf("check omp exit = %d (stderr: %s)", code, errOut)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatalf("decode %q: %v", out, err)
		}
		want := map[string]bool{"decision": true, "effective_decision": true, "rule_id": true, "category": true, "reason": true, "audit_only": true}
		if len(m) != len(want) {
			t.Errorf("output keys = %d, want %d: %v", len(m), len(want), m)
		}
		for k := range want {
			if _, ok := m[k]; !ok {
				t.Errorf("missing key %q in %v", k, m)
			}
		}
		return m
	}

	// Unmatched ls call: allow, and the event line carries no matched_targets.
	decide(t, `{"toolName":"bash","args":{"command":"ls"},"cwd":"`+home+`","sessionId":"s1","interactive":false}`)
	data, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "matched_targets") {
		t.Fatalf("allow event emitted matched_targets: %s", data)
	}

	// curl call matches the audit-mode learned rule: matched_targets is
	// written, the bearer secret leaks nowhere, stdout keeps the 6 keys.
	m := decide(t, `{"toolName":"bash","args":{"command":"curl -H \"Authorization: Bearer secret1234567890\" https://x"},"cwd":"`+home+`","sessionId":"s2","interactive":false}`)
	if m["decision"] != "ask" || m["effective_decision"] != "allow" || m["audit_only"] != true {
		t.Errorf("curl decision = %v, want ask/allow/audit_only", m)
	}
	if m["rule_id"] != "learned-curl" {
		t.Errorf("rule_id = %v, want learned-curl", m["rule_id"])
	}
	data, err = os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("events = %d lines, want 2", len(lines))
	}
	var ev audit.Event
	if err := json.Unmarshal([]byte(lines[1]), &ev); err != nil {
		t.Fatalf("parse event: %v", err)
	}
	if len(ev.MatchedTargets) == 0 {
		t.Fatalf("event missing matched_targets: %s", lines[1])
	}
	if strings.Contains(string(data), "secret1234567890") {
		t.Fatalf("secret leaked in events.jsonl: %s", data)
	}
}
func TestCheckAuditRedactsSecretCrossingCutoff(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	eventsPath := filepath.Join(home, "events.jsonl")
	policyPath := filepath.Join(home, "policy.json")
	policyJSON := `{
	"version": 1,
	"mode": "audit",
	"hard_gates": [],
	"learned_rules": [
		{
			"id": "learned-curl",
			"category": "network",
			"action": "ask",
			"mode": "audit",
			"command_patterns": ["curl"],
			"reason": "curl seen in corpus"
		}
	]
}`
	if err := os.WriteFile(policyPath, []byte(policyJSON), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--harness", "omp", "--policy", policyPath, "--events", eventsPath}

	// A >130-char curl command whose token= secret starts at index 100 and
	// crosses the 120-rune truncation cutoff. No & ; | characters: they
	// would split the command into separate segments.
	cmd := "curl -sS https://example.com/api/v1/items//0123456789/0123456789/0123456789/0123456789/0123456789/a/token=0123456789abcdef0123456789abcdef012345"
	if len(cmd) <= 130 {
		t.Fatalf("command length = %d, want > 130", len(cmd))
	}
	if idx := strings.Index(cmd, "token=0123"); idx != 100 {
		t.Fatalf("secret starts at index %d, want 100", idx)
	}
	stdin := `{"toolName":"bash","args":{"command":"` + cmd + `"},"cwd":"` + home + `","sessionId":"s1","interactive":false}`
	code, _, errOut := runCLI(t, args, stdin)
	if code != 0 {
		t.Fatalf("check omp exit = %d (stderr: %s)", code, errOut)
	}
	data, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("events = %d lines, want 1", len(lines))
	}
	var ev audit.Event
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("parse event: %v", err)
	}
	found := false
	for _, mt := range ev.MatchedTargets {
		if strings.Contains(mt, "token=[REDACTED]") {
			found = true
		}
	}
	if !found {
		t.Fatalf("matched_targets missing token=[REDACTED]: %+v", ev.MatchedTargets)
	}
	if strings.Contains(string(data), "0123456789abcdef") {
		t.Fatalf("secret leaked in events.jsonl: %s", data)
	}
}

func TestStatus(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	eventsPath := filepath.Join(home, "events.jsonl")
	policyPath := filepath.Join(home, "policy.json")

	ev := audit.Event{
		TS:                "2026-12-12T00:00:00Z",
		Harness:           "omp",
		SessionID:         "s1",
		Tool:              "bash",
		Decision:          "force_ask",
		EffectiveDecision: "force_ask",
		RuleID:            "hard-catastrophic-rm",
		Category:          "catastrophic_rm",
		Reason:            "recursive rm of " + home,
	}
	if err := audit.NewLogger(eventsPath).Append(ev); err != nil {
		t.Fatalf("seed event: %v", err)
	}

	code, out, errOut := runCLI(t, []string{"status", "--policy", policyPath, "--events", eventsPath, "--limit", "5"}, "")
	if code != 0 {
		t.Fatalf("status exit = %d (stderr: %s)", code, errOut)
	}
	for _, want := range []string{"mode: audit", "hard gates: 5", "total (allow 0, ask 0, force_ask 1, deny 0", "hard-catastrophic-rm"} {
		if !strings.Contains(out, want) {
			t.Errorf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestCheckAGYFailClosed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	eventsPath := filepath.Join(home, "events.jsonl")
	policyPath := filepath.Join(home, "policy.json")
	if err := os.WriteFile(policyPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"check", "--harness", "agy", "--policy", policyPath, "--events", eventsPath}
	stdin := `{"toolCall":{"id":"t1","name":"ls","args":{}},"cwd":"` + home + `","conversationId":"conv-1"}`
	code, out, errOut := runCLI(t, args, stdin)
	if code != 0 {
		t.Fatalf("check agy with corrupt policy exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	var dec map[string]string
	if err := json.Unmarshal([]byte(out), &dec); err != nil {
		t.Fatalf("decode decision %q: %v", out, err)
	}
	if len(dec) != 2 {
		t.Errorf("decision keys = %v, want exactly [decision reason]", dec)
	}
	if dec["decision"] != "deny" {
		t.Errorf("decision = %q, want deny", dec["decision"])
	}
	if !strings.HasPrefix(dec["reason"], "[agent-guardrails] ") || len(dec["reason"]) <= len("[agent-guardrails] ") {
		t.Errorf("reason = %q, want [agent-guardrails] prefix with detail", dec["reason"])
	}
	if !strings.Contains(errOut, "check:") {
		t.Errorf("stderr = %q, want detailed error", errOut)
	}
}

func TestCheckAGYFailClosedUnwritableEvents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// An existing directory makes the audit append fail (EISDIR on open).
	eventsPath := filepath.Join(home, "events-dir")
	if err := os.Mkdir(eventsPath, 0700); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(home, "policy.json") // missing -> default policy
	args := []string{"check", "--harness", "agy", "--policy", policyPath, "--events", eventsPath}
	// A plain ls would normally allow; an unwritable audit log must deny.
	stdin := `{"toolCall":{"id":"t1","name":"ls","args":{}},"cwd":"` + home + `","conversationId":"conv-1"}`
	code, out, errOut := runCLI(t, args, stdin)
	if code != 0 {
		t.Fatalf("check agy with unwritable events exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	var dec map[string]string
	if err := json.Unmarshal([]byte(out), &dec); err != nil {
		t.Fatalf("decode decision %q: %v", out, err)
	}
	if len(dec) != 2 {
		t.Errorf("decision keys = %v, want exactly [decision reason]", dec)
	}
	if dec["decision"] != "deny" {
		t.Errorf("decision = %q, want deny", dec["decision"])
	}
	if !strings.HasPrefix(dec["reason"], "[agent-guardrails] ") || len(dec["reason"]) <= len("[agent-guardrails] ") {
		t.Errorf("reason = %q, want [agent-guardrails] prefix with detail", dec["reason"])
	}
	if !strings.Contains(errOut, "audit log write failed") {
		t.Errorf("stderr = %q, want audit append detail", errOut)
	}
}

func TestCheckAGYFailClosedHomeError(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runWithHome([]string{"check", "--harness", "agy"},
		func() (string, error) { return "", errors.New("no home") },
		strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("check agy with home error exit = %d, want 0 (stderr: %s)", code, errBuf.String())
	}
	var dec map[string]string
	if err := json.Unmarshal(out.Bytes(), &dec); err != nil {
		t.Fatalf("decode decision %q: %v", out.String(), err)
	}
	if len(dec) != 2 {
		t.Errorf("decision keys = %v, want exactly [decision reason]", dec)
	}
	if dec["decision"] != "deny" {
		t.Errorf("decision = %q, want deny", dec["decision"])
	}
	if !strings.Contains(errBuf.String(), "no home") {
		t.Errorf("stderr = %q, want home lookup detail", errBuf.String())
	}
}
func TestCheckAGYFlagParseFailure(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	args := []string{"check", "--harness", "agy", "--bogus"}
	code, out, errOut := runCLI(t, args, "")
	if code != 0 {
		t.Fatalf("check agy flag parse failure exit = %d, want 0 (stderr: %s)", code, errOut)
	}
	var dec map[string]string
	if err := json.Unmarshal([]byte(out), &dec); err != nil {
		t.Fatalf("decode decision %q: %v", out, err)
	}
	if len(dec) != 2 {
		t.Errorf("decision keys = %v, want exactly [decision reason]", dec)
	}
	if dec["decision"] != "deny" {
		t.Errorf("decision = %q, want deny", dec["decision"])
	}
	if !strings.HasPrefix(dec["reason"], "[agent-guardrails] ") || len(dec["reason"]) <= len("[agent-guardrails] ") {
		t.Errorf("reason = %q, want [agent-guardrails] prefix with detail", dec["reason"])
	}
	if !strings.Contains(errOut, "flag parse failed") {
		t.Errorf("stderr = %q, want flag parse detail", errOut)
	}
}

func TestCheckAGYFailClosedHomeErrorAllSpellings(t *testing.T) {
	spellings := [][]string{
		{"check", "--harness", "agy"},
		{"check", "--harness=agy"},
		{"check", "-harness", "agy"},
		{"check", "-harness=agy"},
	}
	for _, args := range spellings {
		var out, errBuf bytes.Buffer
		code := runWithHome(args,
			func() (string, error) { return "", errors.New("no home") },
			strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("check %v with home error exit = %d, want 0 (stderr: %s)", args, code, errBuf.String())
		}
		var dec map[string]string
		if err := json.Unmarshal(out.Bytes(), &dec); err != nil {
			t.Fatalf("decode decision %q: %v", out.String(), err)
		}
		if len(dec) != 2 {
			t.Errorf("decision keys = %v, want exactly [decision reason]", dec)
		}
		if dec["decision"] != "deny" {
			t.Errorf("decision = %q, want deny", dec["decision"])
		}
		if !strings.HasPrefix(dec["reason"], "[agent-guardrails] ") || len(dec["reason"]) <= len("[agent-guardrails] ") {
			t.Errorf("reason = %q, want [agent-guardrails] prefix with detail", dec["reason"])
		}
	}
}

func TestProposeDuplicateSnapshot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ompDir := filepath.Join(home, "omp")
	if err := os.MkdirAll(filepath.Join(ompDir, "s1"), 0700); err != nil {
		t.Fatal(err)
	}
	session := `{"type":"session","cwd":"` + filepath.Join(home, "projects", "repo") + `","timestamp":"2026-12-01T00:00:00Z"}` + "\n" +
		`{"type":"message","message":{"role":"assistant","content":[{"type":"toolCall","name":"bash","arguments":{"command":"cd /repo && systemctl status foo"}}]}}` + "\n"
	if err := os.WriteFile(filepath.Join(ompDir, "s1", "session.jsonl"), []byte(session), 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(home, "auth.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Record each submitted proposal's candidate binding so repeat runs can
	// be compared.
	var submittedSHAs []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			if ev, ok := body["evidence"].(map[string]any); ok {
				mu.Lock()
				submittedSHAs = append(submittedSHAs, fmt.Sprint(ev["candidate_sha256"]))
				mu.Unlock()
			}
		}
		http.Error(w, `{"error":"proposal with duplicate id already exists"}`, http.StatusConflict)
	}))
	defer srv.Close()

	policyPath := filepath.Join(home, "policy.json")
	candidateOut := filepath.Join(home, "candidate-policy.json")
	args := []string{
		"propose",
		"--agy-dir", filepath.Join(home, "agy"),
		"--omp-dir", ompDir,
		"--policy", policyPath,
		"--candidate-out", candidateOut,
		"--host-ops-url", srv.URL,
		"--token-file", tokenFile,
		"--llm=false",
	}
	// Seed the policy so both runs load the same existing bytes: a missing
	// policy would stamp a fresh UpdatedAt per run and never reuse.
	if code, _, errOut := runCLI(t, []string{"init", "--policy", policyPath}, ""); code != 0 {
		t.Fatalf("init exit = %d (stderr: %s)", code, errOut)
	}
	code, out, errOut := runCLI(t, args, "")
	if code != 0 {
		t.Fatalf("propose exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "already submitted (unchanged)") {
		t.Errorf("stdout = %q, want duplicate notice", out)
	}

	dir := policy.DefaultProposalsDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read proposals dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("proposals dir = %v, want one snapshot", entries)
	}
	snapshotPath := filepath.Join(dir, entries[0].Name())
	if !strings.Contains(out, entries[0].Name()[:len(entries[0].Name())-len(".json")]) {
		t.Errorf("stdout %q does not name snapshot %q", out, entries[0].Name())
	}
	if _, err := os.Stat(candidateOut); err != nil {
		t.Errorf("candidate copy missing: %v", err)
	}
	firstBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}

	// Repeat run over the identical corpus: the snapshot is reused byte for
	// byte and the submitted candidate_sha256 is unchanged.
	code, out, errOut = runCLI(t, args, "")
	if code != 0 {
		t.Fatalf("repeat propose exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "already submitted (unchanged)") {
		t.Errorf("repeat stdout = %q, want duplicate notice", out)
	}
	repeatBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, repeatBytes) {
		t.Error("snapshot bytes changed on identical repeat run")
	}
	mu.Lock()
	if len(submittedSHAs) != 2 || submittedSHAs[0] != submittedSHAs[1] || submittedSHAs[0] == "" {
		t.Errorf("submitted candidate_sha256 = %v, want two identical non-empty SHAs", submittedSHAs)
	}
	mu.Unlock()

	// Differing policy bytes under the same proposal ID: the ID digests rule
	// IDs and diff only, so a changed hard gate keeps the ID while changing
	// the snapshot content. UpdatedAt alone is now volatile metadata and is
	// reused, so the conflict is driven by the real gate change. The run
	// must fail and leave the snapshot alone.
	shifted := policy.DefaultPolicy(home)
	shifted.UpdatedAt = shifted.UpdatedAt.Add(-time.Hour)
	shifted.HardGates[0].Action = "deny"
	if err := policy.Save(policyPath, shifted); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, args, "")
	if code == 0 {
		t.Fatal("conflicting snapshot accepted")
	}
	if !strings.Contains(errOut, "snapshot already exists with different content") {
		t.Errorf("stderr = %q, want snapshot conflict detail", errOut)
	}
	conflictBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, conflictBytes) {
		t.Error("snapshot bytes overwritten on conflict")
	}
	mu.Lock()
	if len(submittedSHAs) != 2 {
		t.Errorf("conflicting run submitted anyway: %d submissions", len(submittedSHAs))
	}
	mu.Unlock()

	// --candidate-out inside the proposals dir is rejected before any file
	// is touched.
	inner := filepath.Join(dir, "candidate-policy.json")
	code, _, errOut = runCLI(t, append(append([]string{}, args...), "--candidate-out", inner), "")
	if code != 1 {
		t.Errorf("candidate-out inside proposals exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(errOut, "must not be inside") {
		t.Errorf("stderr = %q, want proposals-dir rejection", errOut)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("proposals dir = %v after rejected candidate-out, want one snapshot", entries)
	}
}

func TestProposeZeroRulesRepeat(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	policyPath := filepath.Join(home, "policy.json")
	tokenFile := filepath.Join(home, "auth.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// An empty corpus synthesizes no candidate rules, so neither run may
	// reach the host-ops server.
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, `{"error":"unexpected"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()

	args := []string{
		"propose",
		"--agy-dir", filepath.Join(home, "agy"),
		"--omp-dir", filepath.Join(home, "omp"),
		"--policy", policyPath,
		"--host-ops-url", srv.URL,
		"--token-file", tokenFile,
		"--llm=false",
	}
	// Seed the policy so both runs load the same existing bytes.
	if code, _, errOut := runCLI(t, []string{"init", "--policy", policyPath}, ""); code != 0 {
		t.Fatalf("init exit = %d (stderr: %s)", code, errOut)
	}

	dir := policy.DefaultProposalsDir(home)
	check := func(label string) {
		code, out, errOut := runCLI(t, args, "")
		if code != 0 {
			t.Fatalf("%s propose exit = %d (stderr: %s)", label, code, errOut)
		}
		if !strings.Contains(out, "no new candidate rules") {
			t.Errorf("%s stdout = %q, want no-new-rules notice", label, out)
		}
		entries, err := os.ReadDir(dir)
		if err == nil && len(entries) != 0 {
			t.Errorf("%s proposals dir = %v, want empty", label, entries)
		} else if err != nil && !os.IsNotExist(err) {
			t.Fatalf("%s read proposals dir: %v", label, err)
		}
	}
	check("first")

	// Bump UpdatedAt without adding rules: still no new candidate rules.
	p, err := policy.LoadOrDefault(policyPath, home)
	if err != nil {
		t.Fatal(err)
	}
	p.UpdatedAt = p.UpdatedAt.Add(time.Hour)
	if err := policy.Save(policyPath, p); err != nil {
		t.Fatal(err)
	}
	check("repeat")

	if n := requests.Load(); n != 0 {
		t.Errorf("host-ops requests = %d, want 0", n)
	}
}

func TestProposeSymlinkedProposalsDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	// A real proposals dir, symlinked in place of the default one.
	realProposals := filepath.Join(home, "real-proposals")
	if err := os.MkdirAll(realProposals, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := policy.DefaultProposalsDir(home)
	if err := os.MkdirAll(filepath.Dir(linkDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realProposals, linkDir); err != nil {
		t.Fatal(err)
	}

	// Pre-create a snapshot in the real dir; --candidate-out targets it by
	// its real path, which must be rejected as inside the proposals dir.
	id := "ag-policy-symlinktest0000"
	snapPath := filepath.Join(realProposals, id+".json")
	snapBytes := []byte("{\"snapshot\":\"symlink-test\"}\n")
	if err := os.WriteFile(snapPath, snapBytes, 0600); err != nil {
		t.Fatal(err)
	}

	code, _, errOut := runCLI(t, []string{
		"propose",
		"--agy-dir", filepath.Join(home, "agy"),
		"--omp-dir", filepath.Join(home, "omp"),
		"--candidate-out", snapPath,
		"--llm=false",
	}, "")
	if code != 1 {
		t.Fatalf("propose with symlinked proposals exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(errOut, "must not be inside") {
		t.Errorf("stderr = %q, want proposals-dir rejection", errOut)
	}
	got, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, snapBytes) {
		t.Error("snapshot bytes changed by rejected candidate-out")
	}
}

func TestProposeCandidateOutIsPolicy(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	seed := policy.DefaultPolicy(home)
	policyPath := filepath.Join(home, "policy.json")
	if err := policy.Save(policyPath, seed); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}

	// --candidate-out set directly to --policy.
	code, _, errOut := runCLI(t, []string{
		"propose",
		"--policy", policyPath,
		"--candidate-out", policyPath,
		"--llm=false",
	}, "")
	if code != 1 {
		t.Fatalf("candidate-out == policy exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(errOut, "must not be the policy") {
		t.Errorf("stderr = %q, want policy rejection", errOut)
	}
	after, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("policy bytes changed by rejected candidate-out")
	}

	// --candidate-out targeting --policy through a symlinked parent dir.
	realDir := filepath.Join(home, "real-config")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	realPolicy := filepath.Join(realDir, "policy.json")
	if err := policy.Save(realPolicy, seed); err != nil {
		t.Fatal(err)
	}
	beforeLink, err := os.ReadFile(realPolicy)
	if err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(home, "link-config")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, []string{
		"propose",
		"--policy", realPolicy,
		"--candidate-out", filepath.Join(linkDir, "policy.json"),
		"--llm=false",
	}, "")
	if code != 1 {
		t.Fatalf("symlinked candidate-out exit = %d, want 1 (stderr: %s)", code, errOut)
	}
	if !strings.Contains(errOut, "must not be the policy") {
		t.Errorf("stderr = %q, want policy rejection", errOut)
	}
	afterLink, err := os.ReadFile(realPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeLink, afterLink) {
		t.Error("policy bytes changed by symlinked candidate-out")
	}
}

func TestProposeNoInitDeterministic(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ompDir := filepath.Join(home, "omp")
	if err := os.MkdirAll(filepath.Join(ompDir, "s1"), 0700); err != nil {
		t.Fatal(err)
	}
	session := `{"type":"session","cwd":"` + filepath.Join(home, "projects", "repo") + `","timestamp":"2026-12-01T00:00:00Z"}` + "\n" +
		`{"type":"message","message":{"role":"assistant","content":[{"type":"toolCall","name":"bash","arguments":{"command":"cd /repo && systemctl status foo"}}]}}` + "\n"
	if err := os.WriteFile(filepath.Join(ompDir, "s1", "session.jsonl"), []byte(session), 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(home, "auth.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Record each submitted proposal's ID and candidate binding; the second
	// submission of an ID is a duplicate.
	var mu sync.Mutex
	seen := map[string]bool{}
	var submittedIDs []string
	var submittedSHAs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			id, _ := body["id"].(string)
			mu.Lock()
			submittedIDs = append(submittedIDs, id)
			dup := seen[id]
			seen[id] = true
			if ev, ok := body["evidence"].(map[string]any); ok {
				submittedSHAs = append(submittedSHAs, fmt.Sprint(ev["candidate_sha256"]))
			}
			mu.Unlock()
			if dup {
				http.Error(w, `{"error":"proposal with duplicate id already exists"}`, http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"id":"`+id+`","status":"pending"}`)
			return
		}
		http.Error(w, `{"error":"bad body"}`, http.StatusBadRequest)
	}))
	defer srv.Close()

	policyPath := filepath.Join(home, "policy.json") // never init'd
	candidateOut := filepath.Join(home, "candidate-policy.json")
	args := []string{
		"propose",
		"--agy-dir", filepath.Join(home, "agy"),
		"--omp-dir", ompDir,
		"--policy", policyPath,
		"--candidate-out", candidateOut,
		"--host-ops-url", srv.URL,
		"--token-file", tokenFile,
		"--llm=false",
	}

	// First run without init: submits ag-policy-<id> and never creates the
	// policy file.
	code, out, errOut := runCLI(t, args, "")
	if code != 0 {
		t.Fatalf("first propose exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "submitted proposal ag-policy-") {
		t.Errorf("first stdout = %q, want submitted ag-policy- notice", out)
	}
	if _, err := os.Stat(policyPath); !os.IsNotExist(err) {
		t.Errorf("policy.json created by propose without init: %v", err)
	}

	dir := policy.DefaultProposalsDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read proposals dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("proposals dir = %v, want one snapshot", entries)
	}
	snapshotPath := filepath.Join(dir, entries[0].Name())
	firstBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}

	// Second run: same snapshot bytes, duplicate notice, no policy file.
	code, out, errOut = runCLI(t, args, "")
	if code != 0 {
		t.Fatalf("repeat propose exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "already submitted (unchanged)") {
		t.Errorf("repeat stdout = %q, want duplicate notice", out)
	}
	if _, err := os.Stat(policyPath); !os.IsNotExist(err) {
		t.Errorf("policy.json created by repeat propose: %v", err)
	}
	repeatBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, repeatBytes) {
		t.Error("snapshot bytes differ between runs without init")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(submittedIDs) != 2 || submittedIDs[0] != submittedIDs[1] {
		t.Errorf("submitted IDs = %v, want two identical", submittedIDs)
	}
	if !strings.HasPrefix(submittedIDs[0], "ag-policy-") {
		t.Errorf("submitted ID = %q, want ag-policy- prefix", submittedIDs[0])
	}
	if len(submittedSHAs) != 2 || submittedSHAs[0] != submittedSHAs[1] || submittedSHAs[0] == "" {
		t.Errorf("submitted candidate_sha256 = %v, want two identical non-empty SHAs", submittedSHAs)
	}
}

func TestApplyProposalID(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	policyPath := filepath.Join(home, "policy.json")
	seed := policy.DefaultPolicy(home)
	if err := policy.Save(policyPath, seed); err != nil {
		t.Fatal(err)
	}

	cand := policy.DefaultPolicy(home)
	cand.LearnedRules = []policy.Rule{{ID: "ws-baseline-x", Category: "workspace-scope", Action: "allow", Mode: "audit", Reason: "test"}}
	dir := policy.DefaultProposalsDir(home)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.MarshalIndent(cand, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	id := "ag-policy-test0000"
	if err := os.WriteFile(filepath.Join(dir, id+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI(t, []string{"apply", "--proposal-id", id, "--policy", policyPath}, "")
	if code != 0 {
		t.Fatalf("apply exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "applied policy to") || !strings.Contains(out, "1 learned rules") {
		t.Errorf("stdout = %q", out)
	}

	updated, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	var p policy.Policy
	if err := json.Unmarshal(updated, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.LearnedRules) != 1 || p.LearnedRules[0].ID != "ws-baseline-x" {
		t.Errorf("policy rules = %+v", p.LearnedRules)
	}
	bak, err := os.ReadFile(policyPath + ".bak")
	if err != nil {
		t.Fatalf("read bak: %v", err)
	}
	var old policy.Policy
	if err := json.Unmarshal(bak, &old); err != nil {
		t.Fatal(err)
	}
	if len(old.LearnedRules) != 0 {
		t.Errorf("bak has learned rules: %+v", old.LearnedRules)
	}
	fi, err := os.Stat(policyPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("bak mode = %v, want 0600", fi.Mode().Perm())
	}

	// Neither source flag -> exit 2.
	code, _, _ = runCLI(t, []string{"apply", "--policy", policyPath}, "")
	if code != 2 {
		t.Errorf("apply with no source exit = %d, want 2", code)
	}
	// Both source flags -> exit 2.
	code, _, _ = runCLI(t, []string{"apply", "--proposal-id", id, "--candidate", filepath.Join(dir, id+".json"), "--policy", policyPath}, "")
	if code != 2 {
		t.Errorf("apply with both sources exit = %d, want 2", code)
	}
	// Unsafe proposal ID -> exit 2.
	code, _, errOut = runCLI(t, []string{"apply", "--proposal-id", "../escape", "--policy", policyPath}, "")
	if code != 2 || !strings.Contains(errOut, "invalid proposal ID") {
		t.Errorf("apply unsafe id exit = %d (stderr: %s), want 2", code, errOut)
	}
}

func TestApplyCandidateSHA(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	policyPath := filepath.Join(home, "policy.json")
	seed := policy.DefaultPolicy(home)
	if err := policy.Save(policyPath, seed); err != nil {
		t.Fatal(err)
	}

	cand := policy.DefaultPolicy(home)
	cand.LearnedRules = []policy.Rule{{ID: "ws-baseline-x", Category: "workspace-scope", Action: "allow", Mode: "audit", Reason: "test"}}
	candPath := filepath.Join(home, "candidate.json")
	data, err := json.MarshalIndent(cand, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)

	code, out, errOut := runCLI(t, []string{"apply", "--candidate", candPath, "--expected-sha256", hex.EncodeToString(sum[:]), "--policy", policyPath}, "")
	if code != 0 {
		t.Fatalf("apply exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "applied policy to") {
		t.Errorf("stdout = %q", out)
	}
	if _, err := os.Stat(policyPath + ".bak"); err != nil {
		t.Errorf("bak missing: %v", err)
	}

	// Mismatch: policy.json untouched.
	before, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, []string{"apply", "--candidate", candPath, "--expected-sha256", "deadbeef", "--policy", policyPath}, "")
	if code == 0 {
		t.Fatal("SHA mismatch accepted")
	}
	if !strings.Contains(errOut, "sha256") {
		t.Errorf("stderr = %q, want sha256 detail", errOut)
	}
	after, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("policy.json changed on SHA mismatch")
	}
}

func TestProposeDryRunNoWritesAndCorpusDrift(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ompDir := filepath.Join(home, "omp")
	if err := os.MkdirAll(filepath.Join(ompDir, "s1"), 0700); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(home, "projects", "repo")
	sessionLine := `{"type":"message","message":{"role":"assistant","content":[{"type":"toolCall","name":"bash","arguments":{"command":"ls -la"}}]}}` + "\n"
	session := `{"type":"session","cwd":"` + repo + `","timestamp":"2026-12-01T00:00:00Z"}` + "\n" + sessionLine
	if err := os.WriteFile(filepath.Join(ompDir, "s1", "session.jsonl"), []byte(session), 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(home, "auth.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// host-ops accepts the first proposal and reports duplicates after.
	var mu sync.Mutex
	var requests atomic.Int32
	seen := map[string]bool{}
	var submittedSHAs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil {
			id, _ := body["id"].(string)
			mu.Lock()
			dup := seen[id]
			seen[id] = true
			if ev, ok := body["evidence"].(map[string]any); ok {
				submittedSHAs = append(submittedSHAs, fmt.Sprint(ev["candidate_sha256"]))
			}
			mu.Unlock()
			if dup {
				http.Error(w, `{"error":"proposal with duplicate id already exists"}`, http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"id":"`+id+`","status":"pending"}`)
			return
		}
		http.Error(w, `{"error":"bad body"}`, http.StatusBadRequest)
	}))
	defer srv.Close()

	policyPath := filepath.Join(home, "policy.json")
	candidateOut := filepath.Join(home, "candidate-policy.json")
	args := []string{
		"propose",
		"--agy-dir", filepath.Join(home, "agy"),
		"--omp-dir", ompDir,
		"--policy", policyPath,
		"--candidate-out", candidateOut,
		"--host-ops-url", srv.URL,
		"--token-file", tokenFile,
		"--llm=false",
	}
	if code, _, errOut := runCLI(t, []string{"init", "--policy", policyPath}, ""); code != 0 {
		t.Fatalf("init exit = %d (stderr: %s)", code, errOut)
	}

	// Seed a learned workspace-scope rule so the miner synthesizes the
	// workspace-boundary guard, whose Reason is static: only its evidence
	// counts move when the corpus grows.
	seeded, err := policy.LoadOrDefault(policyPath, home)
	if err != nil {
		t.Fatal(err)
	}
	seeded.LearnedRules = []policy.Rule{{
		ID:           "ws-baseline-repo",
		Category:     "workspace-scope",
		Action:       "allow",
		Mode:         "audit",
		PathPrefixes: []string{repo},
		Reason:       "seeded baseline",
	}}
	if err := policy.Save(policyPath, seeded); err != nil {
		t.Fatal(err)
	}

	// --dry-run: valid proposal JSON, nothing written anywhere.
	code, out, errOut := runCLI(t, append(append([]string{}, args...), "--dry-run"), "")
	if code != 0 {
		t.Fatalf("dry-run propose exit = %d (stderr: %s)", code, errOut)
	}
	var proposal map[string]any
	if err := json.Unmarshal([]byte(out), &proposal); err != nil {
		t.Fatalf("dry-run stdout not JSON: %v (%s)", err, out)
	}
	if id, _ := proposal["id"].(string); id == "" {
		t.Errorf("dry-run proposal id empty: %s", out)
	}
	ev, _ := proposal["evidence"].(map[string]any)
	firstSHA, _ := ev["candidate_sha256"].(string)
	if firstSHA == "" {
		t.Errorf("dry-run evidence.candidate_sha256 empty: %v", ev)
	}
	if _, err := os.Stat(candidateOut); !os.IsNotExist(err) {
		t.Errorf("--candidate-out written by dry-run: %v", err)
	}
	dir := policy.DefaultProposalsDir(home)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("proposals dir created by dry-run: %v", err)
	}

	// Real run: snapshot written, proposal accepted.
	code, out, errOut = runCLI(t, args, "")
	if code != 0 {
		t.Fatalf("real propose exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "submitted proposal ") {
		t.Errorf("real stdout = %q, want submitted notice", out)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read proposals dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("proposals dir = %v, want one snapshot", entries)
	}
	snapshotPath := filepath.Join(dir, entries[0].Name())
	firstBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	onDiskSum := sha256.Sum256(firstBytes)
	if got := hex.EncodeToString(onDiskSum[:]); got != firstSHA {
		t.Errorf("dry-run preview sha %q != published snapshot sha %q", firstSHA, got)
	}
	if _, err := os.Stat(candidateOut); err != nil {
		t.Errorf("candidate copy missing after real run: %v", err)
	}

	// Corpus drift: append another tool call to the same session. The
	// guard rule's evidence count moves but its ID and Reason do not, so
	// the snapshot is reused and the sha is unchanged.
	if err := os.WriteFile(filepath.Join(ompDir, "s1", "session.jsonl"), []byte(session+sessionLine), 0600); err != nil {
		t.Fatal(err)
	}

	// Second dry-run after the drift: still read-only, still no POST, and
	// the binding is the immutable on-disk snapshot's sha — not the
	// drifted draft's hash.
	candBefore, err := os.ReadFile(candidateOut)
	if err != nil {
		t.Fatal(err)
	}
	reqsBefore := requests.Load()
	code, out, errOut = runCLI(t, append(append([]string{}, args...), "--dry-run"), "")
	if code != 0 {
		t.Fatalf("second dry-run exit = %d (stderr: %s)", code, errOut)
	}
	var drifted map[string]any
	if err := json.Unmarshal([]byte(out), &drifted); err != nil {
		t.Fatalf("second dry-run stdout not JSON: %v (%s)", err, out)
	}
	ev2, _ := drifted["evidence"].(map[string]any)
	sha2, _ := ev2["candidate_sha256"].(string)
	if want := hex.EncodeToString(onDiskSum[:]); sha2 != want {
		t.Errorf("second dry-run candidate_sha256 = %q, want on-disk snapshot sha %q", sha2, want)
	}
	if n := requests.Load(); n != reqsBefore {
		t.Errorf("second dry-run sent %d request(s), want 0", n-reqsBefore)
	}
	candAfter, err := os.ReadFile(candidateOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(candBefore, candAfter) {
		t.Error("candidate copy changed by second dry-run")
	}
	snapMid, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, snapMid) {
		t.Error("snapshot bytes changed by second dry-run")
	}

	code, out, errOut = runCLI(t, args, "")
	if code != 0 {
		t.Fatalf("drift propose exit = %d (stderr: %s)", code, errOut)
	}
	if !strings.Contains(out, "already submitted (unchanged)") {
		t.Errorf("drift stdout = %q, want duplicate notice", out)
	}
	secondBytes, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Error("snapshot bytes changed on corpus drift")
	}
	mu.Lock()
	if len(submittedSHAs) != 2 || submittedSHAs[0] != submittedSHAs[1] || submittedSHAs[0] == "" {
		t.Errorf("submitted candidate_sha256 = %v, want two identical non-empty SHAs", submittedSHAs)
	}
	mu.Unlock()
}
