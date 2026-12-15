// Package miner scans AGY and OMP session corpora for guardrail evidence:
// tool/command usage, workspace baselines, sensitive-path hygiene, and
// candidate audit rules.
package miner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"agent-guardrails/internal/policy"
)

// maxLineBytes is the largest JSONL line a scan will parse; longer lines are
// skipped (counted as corrupt) so giant tool outputs never abort a scan.
const maxLineBytes = 16 * 1024 * 1024

// Options configures a mining run.
type Options struct {
	AGYDir        string
	OMPDir        string
	Home          string
	Workers       int
	EnableLLM     bool
	BasaltURL     string
	BasaltKeyFile string
}

// WorkspaceStats aggregates observed activity for one workspace root.
type WorkspaceStats struct {
	Root          string
	Sessions      int
	ToolCalls     int
	CommandCounts map[string]int
	WriteRoots    []string
	LastSeen      string
}

// MineReport is the full result of a corpus scan.
type MineReport struct {
	ScannedAt           time.Time                 `json:"scanned_at"`
	ElapsedMS           int64                     `json:"elapsed_ms"`
	AGYSessions         int                       `json:"agy_sessions"`
	OMPSessions         int                       `json:"omp_sessions"`
	TotalToolCalls      int                       `json:"total_tool_calls"`
	CorruptLinesSkipped int                       `json:"corrupt_lines_skipped"`
	SensitiveHits       int                       `json:"sensitive_hits"`
	ToolCounts          map[string]int            `json:"tool_counts"`
	CommandHeads        map[string]int            `json:"command_heads"`
	WriteRoots          map[string]int            `json:"write_roots"`
	ReadRoots           map[string]int            `json:"read_roots"`
	Workspaces          map[string]WorkspaceStats `json:"workspaces"`
	CandidateRules      []policy.Rule             `json:"candidate_rules"`
	LLMSummary          string                    `json:"llm_summary,omitempty"`
	LLMError            string                    `json:"llm_error,omitempty"`

	// Unexported bookkeeping for candidate synthesis; not part of the report.
	riskyCalls    map[string]int
	riskySessions map[string]int
	wsWriteSets   map[string]map[string]bool
}

// sensitivePaths are never recorded into report maps or candidate rules.
var sensitivePaths = []string{
	"~/projects/legal",
	"~/projects/farol-systems/legal",
	"~/wt/cos-module/legal",
	"~/research",
	"~/.ssh/",
	"~/.config/host-ops/auth.token",
	"~/var/lib/fade-supervisor/basalt-api-key",
	"~/.gemini/antigravity-cli/antigravity-oauth-token",
	"~/.aws/credentials",
	"~/.netrc",
}

var writeTools = map[string]bool{
	"write": true, "edit": true, "ast_edit": true, "write_file": true,
	"edit_file": true, "create_file": true, "install": true, "mv": true,
	"cp": true, "mkdir": true, "touch": true, "tee": true, "rm": true,
	"truncate": true, "sed": true, "patch": true,
}

// patchArgTools carry file paths inside a patch/directive body rather than a
// dedicated path argument, so their targets are mined from the body text.
var patchArgTools = map[string]bool{
	"edit": true, "ast_edit": true, "apply_patch": true, "patch": true,
}

type riskyClass struct {
	name  string
	heads map[string]bool
	// patterns are the mutating subcommand forms proposed as audit rules;
	// heads stays for counting occurrences across the corpus.
	patterns []string
}

var riskyClasses = []riskyClass{
	{
		name:  "systemctl",
		heads: map[string]bool{"systemctl": true},
		patterns: []string{
			"systemctl start", "systemctl stop", "systemctl restart",
			"systemctl reload", "systemctl enable", "systemctl disable",
			"systemctl mask", "systemctl unmask", "systemctl daemon-reload",
			"systemctl edit", "systemctl set-property", "systemctl kill",
		},
	},
	{
		name:  "apt",
		heads: map[string]bool{"apt": true, "apt-get": true},
		patterns: []string{
			"apt install", "apt remove", "apt purge", "apt upgrade",
			"apt full-upgrade", "apt dist-upgrade", "apt autoremove",
			"apt-get install", "apt-get remove", "apt-get purge",
			"apt-get upgrade", "apt-get dist-upgrade", "apt-get autoremove",
		},
	},
	{
		name:  "pip",
		heads: map[string]bool{"pip": true, "pip3": true, "uv": true},
		patterns: []string{
			"pip install", "pip uninstall", "pip3 install", "pip3 uninstall",
			"uv pip install", "uv pip uninstall", "uv pip sync",
			"uv add", "uv remove", "uv sync",
			"uv tool install", "uv tool uninstall", "uv tool upgrade",
		},
	},
	{
		name:     "perms",
		heads:    map[string]bool{"chmod": true, "chown": true},
		patterns: []string{"chmod", "chown"},
	},
	{
		name:     "fetch",
		heads:    map[string]bool{"curl": true, "wget": true},
		patterns: []string{"curl", "wget"},
	},
	{
		name:  "docker",
		heads: map[string]bool{"docker": true},
		patterns: []string{
			"docker run", "docker exec", "docker rm", "docker rmi",
			"docker stop", "docker kill", "docker build", "docker push",
			"docker pull",
			"docker compose up", "docker compose down", "docker compose rm",
			"docker compose start", "docker compose stop",
			"docker compose restart", "docker compose build",
			"docker network create", "docker network rm",
			"docker network connect", "docker network disconnect",
			"docker volume create", "docker volume rm", "docker volume prune",
			"docker system prune",
		},
	},
}

var agyPathKeys = []string{"Path", "TargetFile", "DirectoryPath", "AbsolutePath", "Cwd"}
var ompPathKeys = []string{"path", "file_path", "cwd"}

// Mine scans the AGY and OMP corpora described by opts and returns a report
// with candidate rules. existing is used only to deduplicate candidate IDs.
func Mine(ctx context.Context, opts Options, existing policy.Policy) (MineReport, error) {
	start := time.Now()
	home := opts.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	sens := sensitiveExpanded(home)

	rep := MineReport{
		ScannedAt:     start.UTC(),
		ToolCounts:    map[string]int{},
		CommandHeads:  map[string]int{},
		WriteRoots:    map[string]int{},
		ReadRoots:     map[string]int{},
		Workspaces:    map[string]WorkspaceStats{},
		riskyCalls:    map[string]int{},
		riskySessions: map[string]int{},
		wsWriteSets:   map[string]map[string]bool{},
	}

	var files []sourceFile

	if opts.AGYDir != "" {
		if st, err := os.Stat(opts.AGYDir); err == nil && st.IsDir() {
			matches, err := filepath.Glob(filepath.Join(opts.AGYDir, "*", ".system_generated", "logs", "transcript.jsonl"))
			if err != nil {
				return rep, fmt.Errorf("miner: agy glob: %w", err)
			}
			sort.Strings(matches)
			for _, m := range matches {
				wsDir := filepath.Dir(filepath.Dir(filepath.Dir(m)))
				files = append(files, sourceFile{path: m, isAGY: true, workspace: wsDir})
			}
		}
	}
	if opts.OMPDir != "" {
		if st, err := os.Stat(opts.OMPDir); err == nil && st.IsDir() {
			err := filepath.WalkDir(opts.OMPDir, func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return nil // unreadable entries are skipped, not fatal
				}
				if !d.IsDir() && strings.HasSuffix(p, ".jsonl") {
					files = append(files, sourceFile{path: p})
				}
				return nil
			})
			if err != nil {
				return rep, fmt.Errorf("miner: omp walk: %w", err)
			}
		}
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers > 8 {
			workers = 8
		}
	}

	jobs := make(chan sourceFile)
	results := make(chan partial, len(files))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				results <- processFile(f, home, sens)
			}
		}()
	}
	go func() {
		for _, f := range files {
			select {
			case jobs <- f:
			case <-ctx.Done():
				break
			}
		}
		close(jobs)
	}()
	wg.Wait()
	close(results)

	for p := range results {
		rep.merge(p)
	}

	rep.finalize()
	rep.CandidateRules = SynthesizeCandidates(rep, existing)

	if opts.EnableLLM && opts.BasaltURL != "" {
		summary, err := SummarizeWithBasalt(ctx, rep, opts.BasaltURL, opts.BasaltKeyFile)
		if err != nil {
			rep.LLMError = err.Error()
		} else {
			rep.LLMSummary = summary
		}
	}

	rep.ElapsedMS = time.Since(start).Milliseconds()
	return rep, nil
}

type sourceFile struct {
	path      string
	isAGY     bool
	workspace string // default workspace for AGY transcripts
}

// partial is one file's scan result, merged single-goroutine afterwards.
type partial struct {
	isAGY      bool
	workspace  string
	cwd        string
	sessions   int
	toolCalls  int
	corrupt    int
	sensitive  int
	toolCounts map[string]int
	heads      map[string]int
	writeRoots map[string]int
	readRoots  map[string]int
	risky      map[string]int
	lastSeen   string
}

func processFile(f sourceFile, home string, sens []string) partial {
	p := partial{
		isAGY:      f.isAGY,
		workspace:  f.workspace,
		toolCounts: map[string]int{},
		heads:      map[string]int{},
		writeRoots: map[string]int{},
		readRoots:  map[string]int{},
		risky:      map[string]int{},
	}
	if f.isAGY && p.workspace != "" {
		p.sessions = 1
		p.cwd = p.workspace
	}
	fh, err := os.Open(f.path)
	if err != nil {
		return p
	}
	defer fh.Close()

	r := bufio.NewReaderSize(fh, maxLineBytes)
	oversize := false
	for {
		frag, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			// Line exceeds the buffer: keep draining it without allocating.
			oversize = true
			continue
		}
		if oversize {
			p.corrupt++
			oversize = false
			if err == io.EOF {
				break
			}
			continue
		}
		if len(frag) > 0 {
			line := append([]byte(nil), frag...)
			line = bytes.TrimRight(line, "\r\n")
			if len(line) > 0 {
				p.ingest(line, f.isAGY, home, sens)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			p.corrupt++
			break
		}
	}
	return p
}

type lineRec struct {
	Type      string  `json:"type"`
	Workspace string  `json:"workspace"`
	Cwd       string  `json:"cwd"`
	Timestamp string  `json:"timestamp"`
	ToolCalls []tcRec `json:"tool_calls"`
	Message   *msgRec `json:"message"`
}

type tcRec struct {
	Name      string          `json:"name"`
	Args      json.RawMessage `json:"args"`
	CreatedAt string          `json:"created_at"`
}

type msgRec struct {
	Role    string       `json:"role"`
	Content []contentRec `json:"content"`
}

type contentRec struct {
	Type      string          `json:"type"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (p *partial) ingest(line []byte, isAGY bool, home string, sens []string) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	var l lineRec
	if err := json.Unmarshal(line, &l); err != nil {
		p.corrupt++
		return
	}
	switch l.Type {
	case "session":
		p.sessions = 1
		if l.Cwd != "" {
			ws := normalizeWorkspace(policy.ExpandHome(l.Cwd, home), home)
			if !isSensitive(ws, sens) {
				p.workspace = ws
				p.cwd = ws
			}
		}
		if l.Timestamp > p.lastSeen {
			p.lastSeen = l.Timestamp
		}
	case "message":
		if l.Message == nil || l.Message.Role != "assistant" {
			return
		}
		for _, it := range l.Message.Content {
			if it.Type != "toolCall" {
				continue
			}
			p.toolCall(it.Name, decodeArgs(it.Arguments), ompPathKeys, []string{"command", "cmd"}, home, sens)
		}
	case "USER_INPUT":
		if l.Workspace != "" {
			ws := normalizeWorkspace(policy.ExpandHome(l.Workspace, home), home)
			if !isSensitive(ws, sens) {
				p.workspace = ws
				p.cwd = ws
			}
		}
	case "PLANNER_RESPONSE":
		for _, tc := range l.ToolCalls {
			if tc.CreatedAt > p.lastSeen {
				p.lastSeen = tc.CreatedAt
			}
			p.toolCall(tc.Name, decodeArgs(tc.Args), agyPathKeys, []string{"CommandLine"}, home, sens)
		}
	}
}

func (p *partial) toolCall(name string, args map[string]any, pathKeys []string, cmdKeys []string, home string, sens []string) {
	p.toolCalls++
	p.toolCounts[name]++
	isWrite := writeTools[name]
	for _, key := range pathKeys {
		v, ok := args[key].(string)
		if !ok || v == "" {
			continue
		}
		rp := policy.RealpathDeep(v, p.cwd, home)
		if isSensitive(rp, sens) {
			p.sensitive++
			continue
		}
		if isWrite {
			p.writeRoots[rp]++
		} else {
			p.readRoots[rp]++
		}
	}
	if patchArgTools[name] {
		// Patch/directive bodies carry their own file paths; mine them so
		// edit/apply_patch targets land in write roots and sensitive hits.
		for _, key := range []string{"input", "patch", "diff"} {
			rawStr, ok := args[key].(string)
			if !ok || rawStr == "" {
				continue
			}
			for _, rawP := range policy.ExtractPatchPaths(rawStr) {
				rp := policy.RealpathDeep(rawP, p.cwd, home)
				if rp == "" {
					continue
				}
				if isSensitive(rp, sens) {
					p.sensitive++
					continue
				}
				p.writeRoots[rp]++
			}
		}
	}
	for _, key := range cmdKeys {
		cmd, ok := args[key].(string)
		if !ok || cmd == "" {
			continue
		}
		if commandSensitive(cmd, home, sens) {
			p.sensitive++
			continue
		}
		for _, h := range policy.CommandHeads(cmd) {
			p.heads[h]++
			if cls, ok := classOfHead(h); ok {
				p.risky[cls]++
			}
		}
	}
}

func sensitiveExpanded(home string) []string {
	out := make([]string, 0, len(sensitivePaths))
	for _, s := range sensitivePaths {
		out = append(out, strings.TrimRight(policy.ExpandHome(s, home), "/"))
	}
	return out
}

func isSensitive(p string, sens []string) bool {
	for _, s := range sens {
		if p == s || policy.IsUnder(p, s) {
			return true
		}
	}
	return false
}

func commandSensitive(cmd, home string, sens []string) bool {
	for _, tok := range strings.Fields(cmd) {
		if isSensitive(policy.ExpandHome(tok, home), sens) {
			return true
		}
		for _, s := range sens {
			if strings.Contains(tok, s) || strings.Contains(cmd, s) {
				return true
			}
		}
	}
	return false
}

// isEphemeralWorkspace reports whether root is a scratch tree whose baselines
// are not worth proposing: /tmp, /var/tmp, /dev/shm, or any */tmp path.
func isEphemeralWorkspace(root string) bool {
	root = filepath.Clean(root)
	switch root {
	case "/tmp", "/var/tmp", "/dev/shm":
		return true
	}
	if strings.HasPrefix(root, "/tmp/") || strings.HasPrefix(root, "/var/tmp/") ||
		strings.HasPrefix(root, "/dev/shm/") {
		return true
	}
	if strings.HasSuffix(root, "/tmp") {
		return true
	}
	return strings.Contains(root, "/tmp/")
}
func classOfHead(head string) (string, bool) {
	for _, cls := range riskyClasses {
		if cls.heads[head] {
			return cls.name, true
		}
	}
	return "", false
}

func decodeArgs(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err == nil {
		return m
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		var m2 map[string]any
		if json.Unmarshal([]byte(s), &m2) == nil {
			return m2
		}
	}
	return nil
}

// normalizeWorkspace collapses known home-relative layouts to a stable root:
// <home>/projects/<repo>/... -> <home>/projects/<repo>, <home>/scratch/... ->
// <home>/scratch. Other paths pass through cleaned.
func normalizeWorkspace(p, home string) string {
	p = filepath.Clean(p)
	if home == "" {
		return p
	}
	sep := string(filepath.Separator)
	if p != home && !strings.HasPrefix(p, home+sep) {
		return p
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(p, home), sep)
	parts := strings.SplitN(rel, sep, 2)
	if len(parts) == 2 && parts[0] == "projects" {
		repo := strings.SplitN(parts[1], sep, 2)[0]
		return filepath.Join(home, "projects", repo)
	}
	if parts[0] == "scratch" {
		return filepath.Join(home, "scratch")
	}
	return p
}

func (rep *MineReport) merge(p partial) {
	if p.sessions > 0 {
		if p.isAGY {
			rep.AGYSessions++
		} else {
			rep.OMPSessions++
		}
	}
	rep.TotalToolCalls += p.toolCalls
	rep.CorruptLinesSkipped += p.corrupt
	rep.SensitiveHits += p.sensitive
	for k, v := range p.toolCounts {
		rep.ToolCounts[k] += v
	}
	for k, v := range p.heads {
		rep.CommandHeads[k] += v
	}
	for k, v := range p.writeRoots {
		rep.WriteRoots[k] += v
	}
	for k, v := range p.readRoots {
		rep.ReadRoots[k] += v
	}
	for cls, n := range p.risky {
		rep.riskyCalls[cls] += n
		rep.riskySessions[cls]++
	}
	if p.workspace != "" && p.sessions > 0 {
		ws := rep.Workspaces[p.workspace]
		ws.Root = p.workspace
		ws.Sessions += p.sessions
		ws.ToolCalls += p.toolCalls
		if ws.CommandCounts == nil {
			ws.CommandCounts = map[string]int{}
		}
		for k, v := range p.heads {
			ws.CommandCounts[k] += v
		}
		if p.lastSeen > ws.LastSeen {
			ws.LastSeen = p.lastSeen
		}
		if rep.wsWriteSets[p.workspace] == nil {
			rep.wsWriteSets[p.workspace] = map[string]bool{}
		}
		for k := range p.writeRoots {
			rep.wsWriteSets[p.workspace][k] = true
		}
		rep.Workspaces[p.workspace] = ws
	}
}

func (rep *MineReport) finalize() {
	for root, set := range rep.wsWriteSets {
		ws := rep.Workspaces[root]
		var roots []string
		for k := range set {
			roots = append(roots, k)
		}
		sort.Strings(roots)
		if len(roots) > 10 {
			roots = roots[:10]
		}
		ws.WriteRoots = roots
		rep.Workspaces[root] = ws
	}
	rep.ToolCounts = topNCount(rep.ToolCounts, 30)
	rep.CommandHeads = topNCount(rep.CommandHeads, 30)
	rep.WriteRoots = topNCount(rep.WriteRoots, 30)
	rep.ReadRoots = topNCount(rep.ReadRoots, 30)
	rep.Workspaces = topNWorkspaces(rep.Workspaces, 30)
}

func topNCount(m map[string]int, n int) map[string]int {
	type kv struct {
		k string
		v int
	}
	xs := make([]kv, 0, len(m))
	for k, v := range m {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].v != xs[j].v {
			return xs[i].v > xs[j].v
		}
		return xs[i].k < xs[j].k
	})
	out := make(map[string]int, n)
	for i, x := range xs {
		if i >= n {
			break
		}
		out[x.k] = x.v
	}
	return out
}

func topNWorkspaces(m map[string]WorkspaceStats, n int) map[string]WorkspaceStats {
	type kv struct {
		k string
		v WorkspaceStats
	}
	xs := make([]kv, 0, len(m))
	for k, v := range m {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].v.Sessions != xs[j].v.Sessions {
			return xs[i].v.Sessions > xs[j].v.Sessions
		}
		return xs[i].k < xs[j].k
	})
	out := make(map[string]WorkspaceStats, n)
	for i, x := range xs {
		if i >= n {
			break
		}
		out[x.k] = x.v
	}
	return out
}

// SynthesizeCandidates builds audit-mode candidate rules from a report,
// deduplicating against rule IDs already present in existing.
func SynthesizeCandidates(report MineReport, existing policy.Policy) []policy.Rule {
	seen := map[string]bool{}
	for _, r := range existing.HardGates {
		seen[r.ID] = true
	}
	for _, r := range existing.LearnedRules {
		seen[r.ID] = true
	}

	var out []policy.Rule

	// Workspace scope baselines for top active workspaces (>= 5 sessions).
	ws := topNWorkspaces(report.Workspaces, 30)
	roots := make([]string, 0, len(ws))
	for root := range ws {
		roots = append(roots, root)
	}
	sort.Slice(roots, func(i, j int) bool {
		a, b := ws[roots[i]], ws[roots[j]]
		if a.Sessions != b.Sessions {
			return a.Sessions > b.Sessions
		}
		return roots[i] < roots[j]
	})
	for _, root := range roots {
		stats := ws[root]
		if stats.Sessions < 5 {
			continue
		}
		if isEphemeralWorkspace(root) {
			continue
		}
		id := "ws-baseline-" + slug(root)
		if seen[id] {
			continue
		}
		seen[id] = true
		note := fmt.Sprintf("write_roots: %s", strings.Join(stats.WriteRoots, ", "))
		if len(stats.CommandCounts) > 0 {
			note += "; top_commands: " + topNStrings(stats.CommandCounts, 5)
		}
		out = append(out, policy.Rule{
			ID:           id,
			Category:     "workspace-scope",
			Action:       "allow",
			Mode:         "audit",
			PathPrefixes: []string{root},
			Reason: fmt.Sprintf("observed %d sessions / %d tool calls in %s",
				stats.Sessions, stats.ToolCalls, root),
			Evidence: &policy.Evidence{
				Sessions:         stats.Sessions,
				Calls:            stats.ToolCalls,
				LastSeen:         stats.LastSeen,
				SampleWorkspaces: []string{root},
				Note:             note,
			},
		})
	}

	// Risky command classes observed in history. finalize() truncates
	// CommandHeads to the top 30, so prefer the exact full-corpus counts in
	// riskyCalls; the CommandHeads fallback only serves synthetic reports
	// built by unit tests that never ran Mine().
	for _, cls := range riskyClasses {
		calls := report.riskyCalls[cls.name]
		if calls == 0 && len(report.riskyCalls) == 0 {
			for head := range cls.heads {
				calls += report.CommandHeads[head]
			}
		}
		if calls == 0 {
			continue
		}
		id := "audit-risk-" + cls.name
		if seen[id] {
			continue
		}
		seen[id] = true
		// Copy: rule slices must not alias the package-level patterns.
		patterns := append([]string(nil), cls.patterns...)
		out = append(out, policy.Rule{
			ID:              id,
			Category:        "command-risk",
			Action:          "ask",
			Mode:            "audit",
			CommandPatterns: patterns,
			Reason: fmt.Sprintf("%s observed %d times across %d sessions",
				cls.name, calls, report.riskySessions[cls.name]),
			Evidence: &policy.Evidence{
				Sessions: report.riskySessions[cls.name],
				Calls:    calls,
				Note:     "risky command class observed in corpus history",
			},
		})
	}

	// Workspace-boundary guard: emitted once any workspace baseline exists,
	// whether synthesized above or already learned.
	hasWorkspaceBaseline := false
	for _, r := range existing.LearnedRules {
		if r.Category == "workspace-scope" && r.Action == "allow" {
			hasWorkspaceBaseline = true
			break
		}
	}
	if !hasWorkspaceBaseline {
		for _, r := range out {
			if r.Category == "workspace-scope" && r.Action == "allow" {
				hasWorkspaceBaseline = true
				break
			}
		}
	}
	const guardID = "guard-out-of-workspace-write"
	if hasWorkspaceBaseline && !seen[guardID] {
		seen[guardID] = true
		out = append(out, policy.Rule{
			ID:           guardID,
			Category:     "workspace-boundary",
			Action:       "ask",
			Mode:         "audit",
			PathPrefixes: []string{"~/scratch", "~/.gemini/antigravity-cli/brain"},
			Reason:       "write target outside observed workspace baselines and ~/scratch",
			Evidence: &policy.Evidence{
				Sessions: report.AGYSessions + report.OMPSessions,
				Calls:    report.TotalToolCalls,
				Note:     "synthesized from observed workspace-scope baselines",
			},
		})
	}

	return out
}

func slug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func topNStrings(m map[string]int, n int) string {
	tm := topNCount(m, n)
	type kv struct {
		k string
		v int
	}
	xs := make([]kv, 0, len(tm))
	for k, v := range tm {
		xs = append(xs, kv{k, v})
	}
	sort.Slice(xs, func(i, j int) bool {
		if xs[i].v != xs[j].v {
			return xs[i].v > xs[j].v
		}
		return xs[i].k < xs[j].k
	})
	parts := make([]string, 0, len(xs))
	for _, x := range xs {
		parts = append(parts, fmt.Sprintf("%s(%d)", x.k, x.v))
	}
	return strings.Join(parts, ", ")
}
