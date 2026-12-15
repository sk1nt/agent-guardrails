// Command agent-guardrails is the CLI for the guardrail hook: init a policy,
// evaluate one tool call (AGY PreToolUse or OMP stdin), mine session corpora,
// propose learned rules to host-ops, and report audit status.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"agent-guardrails/internal/audit"
	"agent-guardrails/internal/miner"
	"agent-guardrails/internal/policy"
	"agent-guardrails/internal/propose"
)

const version = "v0.1.0"

const (
	defaultBasaltURL     = "http://127.0.0.1:18014"
	defaultBasaltKeyFile = "~/var/lib/fade-supervisor/basalt-api-key"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is the testable entrypoint: args without the program name, with
// injected stdin/stdout/stderr. It returns the process exit code.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithHome(args, os.UserHomeDir, stdin, stdout, stderr)
}

// runWithHome is run with the home directory resolver injected. An AGY
// check is recognized before homeFn() is called, so a home lookup
// failure fails closed with a strict deny (exit 0) instead of a
// non-zero exit; every other subcommand keeps the non-zero exit.
func runWithHome(args []string, homeFn func() (string, error), stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	home, err := homeFn()
	if err != nil {
		if agyCheckInvoked(args) {
			return agyFailClosed(stdout, stderr, fmt.Sprintf("home dir lookup failed: %v", err))
		}
		fmt.Fprintf(stderr, "agent-guardrails: home dir: %v\n", err)
		return 1
	}

	cmd, rest := args[0], args[1:]
	switch cmd {
	case "init":
		return runInit(rest, home, stdout, stderr)
	case "check":
		return runCheck(rest, stdin, home, stdout, stderr)
	case "mine":
		return runMine(rest, home, stdout, stderr)
	case "propose":
		return runPropose(rest, home, stdout, stderr)
	case "apply":
		return runApply(rest, home, stdout, stderr)
	case "status":
		return runStatus(rest, home, stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "agent-guardrails "+version)
		return 0
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "agent-guardrails: unknown command %q\n", cmd)
		usage(stderr)
		return 2
	}
}

// agyCheckInvoked reports whether args are a `check` invocation with
// --harness agy, in any of the four Go flag spellings.
func agyCheckInvoked(args []string) bool {
	if len(args) == 0 || args[0] != "check" {
		return false
	}
	return hasAGYHarnessFlag(args[1:])
}

// hasAGYHarnessFlag reports whether flagArgs carry --harness agy in any of
// the four Go flag spellings: --harness agy, --harness=agy, -harness agy,
// -harness=agy. Shared by agyCheckInvoked and runCheck so both recognize
// the harness identically.
func hasAGYHarnessFlag(flagArgs []string) bool {
	for i := range len(flagArgs) {
		a := flagArgs[i]
		if a == "--harness=agy" || a == "-harness=agy" {
			return true
		}
		if (a == "--harness" || a == "-harness") && i+1 < len(flagArgs) && flagArgs[i+1] == "agy" {
			return true
		}
	}
	return false
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: agent-guardrails <command> [flags]

commands:
  init      write the default policy.json if missing
  check     evaluate one tool call from stdin (harness agy|omp)
  mine      scan AGY/OMP session corpora for guardrail evidence
  propose   mine, draft a candidate policy, submit to host-ops
  apply     apply a candidate policy file or a saved proposal snapshot
  status    summarize policy and audit events
  version   print the CLI version
`)
}

// corpusDirs returns the default AGY and OMP corpus directories under home.
func corpusDirs(home string) (agyDir, ompDir string) {
	return filepath.Join(home, ".gemini", "antigravity-cli", "brain"),
		filepath.Join(home, ".omp", "agent", "sessions")
}

func runInit(args []string, home string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", policy.DefaultPolicyPath(home), "policy file path")
	force := fs.Bool("force", false, "overwrite an existing policy")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if _, err := os.Stat(*policyPath); err == nil && !*force {
		fmt.Fprintf(stderr, "agent-guardrails: policy already exists at %s (use --force to overwrite)\n", *policyPath)
		return 1
	}

	p := policy.DefaultPolicy(home)
	if err := policy.Save(*policyPath, p); err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: save policy: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "policy: %s\n", *policyPath)
	fmt.Fprintf(stdout, "mode: %s\n", p.Mode)
	fmt.Fprintf(stdout, "hard gates (%d):\n", len(p.HardGates))
	for _, g := range p.HardGates {
		fmt.Fprintf(stdout, "  %s [%s] %s\n", g.ID, g.Category, g.Action)
	}
	return 0
}

// agyPreToolUse is the AGY PreToolUse hook payload (protojson shape).
type agyPreToolUse struct {
	ToolCall       *agyToolCall `json:"toolCall"`
	Cwd            string       `json:"cwd"`
	ConversationID string       `json:"conversationId"`
	WorkspacePaths []string     `json:"workspacePaths"`
}

type agyToolCall struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

// ompCheckRequest is the OMP hook stdin payload.
type ompCheckRequest struct {
	ToolName    string         `json:"toolName"`
	Args        map[string]any `json:"args"`
	Cwd         string         `json:"cwd"`
	SessionID   string         `json:"sessionId"`
	Interactive bool           `json:"interactive"`
}

// ompCheckOutput is the fixed OMP stdout shape.
type ompCheckOutput struct {
	Decision          string `json:"decision"`
	EffectiveDecision string `json:"effective_decision"`
	RuleID            string `json:"rule_id"`
	Category          string `json:"category"`
	Reason            string `json:"reason"`
	AuditOnly         bool   `json:"audit_only"`
}

// agyFailClosed writes the detailed error to stderr and a strict AGY deny
// protojson to stdout, then returns 0: AGY fails open on a non-zero hook
// exit, so every post-flag check failure must still exit 0 with a deny.
func agyFailClosed(stdout, stderr io.Writer, msg string) int {
	fmt.Fprintf(stderr, "agent-guardrails: check: %s\n", msg)
	data, err := json.Marshal(map[string]string{
		"decision": "deny",
		"reason":   "[agent-guardrails] " + msg,
	})
	if err != nil {
		data = []byte(`{"decision":"deny","reason":"[agent-guardrails] check failed"}`)
	}
	fmt.Fprintln(stdout, string(data))
	return 0
}

func runCheck(args []string, stdin io.Reader, home string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	harness := fs.String("harness", "", "hook harness: agy or omp (required)")
	policyPath := fs.String("policy", policy.DefaultPolicyPath(home), "policy file path")
	eventsPath := fs.String("events", audit.DefaultEventsPath(home), "audit events file")
	if err := fs.Parse(args); err != nil {
		if hasAGYHarnessFlag(args) {
			return agyFailClosed(stdout, stderr, fmt.Sprintf("flag parse failed: %v", err))
		}
		return 2
	}
	if *harness != "agy" && *harness != "omp" {
		fmt.Fprintln(stderr, "agent-guardrails: check: --harness must be agy or omp")
		return 2
	}

	raw, err := io.ReadAll(stdin)
	if err != nil {
		if *harness == "agy" {
			return agyFailClosed(stdout, stderr, fmt.Sprintf("read stdin: %v", err))
		}
		fmt.Fprintf(stderr, "agent-guardrails: check: read stdin: %v\n", err)
		return 1
	}

	p, err := policy.LoadOrDefault(*policyPath, home)
	if err != nil {
		if *harness == "agy" {
			return agyFailClosed(stdout, stderr, fmt.Sprintf("load policy: %v", err))
		}
		fmt.Fprintf(stderr, "agent-guardrails: check: %v\n", err)
		return 1
	}

	var req policy.CheckRequest
	switch *harness {
	case "agy":
		var in agyPreToolUse
		if err := json.Unmarshal(raw, &in); err != nil {
			return agyFailClosed(stdout, stderr, fmt.Sprintf("parse agy payload: %v", err))
		}
		if in.ToolCall == nil {
			return agyFailClosed(stdout, stderr, "agy payload has no toolCall")
		}
		var args map[string]any
		if len(in.ToolCall.Args) > 0 {
			if err := json.Unmarshal(in.ToolCall.Args, &args); err != nil {
				return agyFailClosed(stdout, stderr, fmt.Sprintf("parse agy tool args: %v", err))
			}
		}
		req = policy.CheckRequest{
			Harness:     "agy",
			SessionID:   in.ConversationID,
			Cwd:         in.Cwd,
			ToolName:    in.ToolCall.Name,
			Args:        args,
			Interactive: true,
		}
	case "omp":
		var in ompCheckRequest
		if err := json.Unmarshal(raw, &in); err != nil {
			fmt.Fprintf(stderr, "agent-guardrails: check: parse omp payload: %v\n", err)
			return 1
		}
		req = policy.CheckRequest{
			Harness:     "omp",
			SessionID:   in.SessionID,
			Cwd:         in.Cwd,
			ToolName:    in.ToolName,
			Args:        in.Args,
			Interactive: in.Interactive,
		}
	}

	start := time.Now()
	d := policy.Evaluate(p, req, home)
	latency := float64(time.Since(start).Microseconds()) / 1000.0

	// Audit is best-effort for OMP, but AGY must never execute un-audited.
	ev := audit.Event{
		TS:                time.Now().UTC().Format(time.RFC3339Nano),
		Harness:           req.Harness,
		SessionID:         req.SessionID,
		Cwd:               req.Cwd,
		Tool:              req.ToolName,
		Decision:          d.Decision,
		EffectiveDecision: d.EffectiveDecision,
		AuditOnly:         d.AuditOnly,
		RuleID:            d.RuleID,
		Category:          d.Category,
		Reason:            d.Reason,
		LatencyMS:         latency,
	}
	// Only non-allow decisions with matched targets carry them; plain
	// allow events stay compact.
	if d.Decision != "allow" && len(d.MatchedTargets) > 0 {
		ev.MatchedTargets = d.MatchedTargets
	}
	if err := audit.NewLogger(*eventsPath).Append(ev); err != nil {
		if *harness == "agy" {
			return agyFailClosed(stdout, stderr, fmt.Sprintf("audit log write failed: %v", err))
		}
		fmt.Fprintf(stderr, "agent-guardrails: check: audit append: %v\n", err)
	}

	if *harness == "agy" {
		// STRICT AGY protojson: only decision (and reason when not allow).
		out := map[string]string{"decision": d.EffectiveDecision}
		if d.EffectiveDecision != "allow" {
			out["reason"] = "[" + d.RuleID + "] " + d.Reason
		}
		data, err := json.Marshal(out)
		if err != nil {
			return agyFailClosed(stdout, stderr, fmt.Sprintf("encode decision: %v", err))
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	}

	data, err := json.Marshal(ompCheckOutput{
		Decision:          d.Decision,
		EffectiveDecision: d.EffectiveDecision,
		RuleID:            d.RuleID,
		Category:          d.Category,
		Reason:            d.Reason,
		AuditOnly:         d.AuditOnly,
	})
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: check: encode decision: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, string(data))
	return 0
}

func runMine(args []string, home string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mine", flag.ContinueOnError)
	fs.SetOutput(stderr)
	defAGY, defOMP := corpusDirs(home)
	agyDir := fs.String("agy-dir", defAGY, "AGY brain directory")
	ompDir := fs.String("omp-dir", defOMP, "OMP sessions directory")
	policyPath := fs.String("policy", policy.DefaultPolicyPath(home), "policy file path")
	out := fs.String("out", "", "write the full MineReport JSON here")
	llm := fs.Bool("llm", false, "ask the local basalt lane for a prose summary")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	p, err := policy.LoadOrDefault(*policyPath, home)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: mine: %v\n", err)
		return 1
	}

	opts := miner.Options{
		AGYDir:        *agyDir,
		OMPDir:        *ompDir,
		Home:          home,
		EnableLLM:     *llm,
		BasaltURL:     defaultBasaltURL,
		BasaltKeyFile: policy.ExpandHome(defaultBasaltKeyFile, home),
	}
	report, err := miner.Mine(context.Background(), opts, p)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: mine: %v\n", err)
		return 1
	}

	printMineReport(report, stdout)

	if *out != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "agent-guardrails: mine: encode report: %v\n", err)
			return 1
		}
		if err := os.MkdirAll(filepath.Dir(*out), 0700); err != nil {
			fmt.Fprintf(stderr, "agent-guardrails: mine: %v\n", err)
			return 1
		}
		if err := os.WriteFile(*out, append(data, '\n'), 0600); err != nil {
			fmt.Fprintf(stderr, "agent-guardrails: mine: write %s: %v\n", *out, err)
			return 1
		}
		fmt.Fprintf(stdout, "report written to %s\n", *out)
	}
	return 0
}

func printMineReport(report miner.MineReport, w io.Writer) {
	fmt.Fprintf(w, "scanned at %s (%d ms)\n", report.ScannedAt.Format(time.RFC3339), report.ElapsedMS)
	fmt.Fprintf(w, "AGY sessions: %d, OMP sessions: %d\n", report.AGYSessions, report.OMPSessions)
	fmt.Fprintf(w, "tool calls: %d, corrupt lines skipped: %d, sensitive hits: %d\n",
		report.TotalToolCalls, report.CorruptLinesSkipped, report.SensitiveHits)
	fmt.Fprintf(w, "candidate rules: %d\n", len(report.CandidateRules))
	printTop("top tools", topN(report.ToolCounts, 10), w)
	printTop("top command heads", topN(report.CommandHeads, 10), w)
	if report.LLMSummary != "" {
		fmt.Fprintf(w, "llm summary:\n%s\n", report.LLMSummary)
	}
	if report.LLMError != "" {
		fmt.Fprintf(w, "llm error: %s\n", report.LLMError)
	}
}

func printTop(label string, m map[string]int, w io.Writer) {
	if len(m) == 0 {
		return
	}
	type kv struct {
		k string
		v int
	}
	pairs := make([]kv, 0, len(m))
	for k, v := range m {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].v != pairs[j].v {
			return pairs[i].v > pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s=%d", p.k, p.v)
	}
	fmt.Fprintf(w, "%s: %s\n", label, b.String())
}

func topN(m map[string]int, n int) map[string]int {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	out := make(map[string]int, len(keys))
	for _, k := range keys {
		out[k] = m[k]
	}
	return out
}

func runPropose(args []string, home string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("propose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	defAGY, defOMP := corpusDirs(home)
	agyDir := fs.String("agy-dir", defAGY, "AGY brain directory")
	ompDir := fs.String("omp-dir", defOMP, "OMP sessions directory")
	policyPath := fs.String("policy", policy.DefaultPolicyPath(home), "policy file path")
	candidateOut := fs.String("candidate-out",
		filepath.Join(home, ".config", "agent-guardrails", "candidate-policy.json"),
		"draft policy written here")
	hostOpsURL := fs.String("host-ops-url", propose.DefaultBaseURL, "host-ops base URL")
	tokenFile := fs.String("token-file", propose.DefaultTokenFile, "host-ops bearer token file")
	llm := fs.Bool("llm", true, "ask the local basalt lane for a prose summary")
	dryRun := fs.Bool("dry-run", false, "build and print the proposal without POSTing")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	// The working candidate copy must never land inside the immutable
	// proposals directory, where it could overwrite a saved snapshot. Check
	// the clean path and the symlink-resolved path against both the literal
	// proposals dir and its symlink-resolved target, so a symlinked proposals
	// dir cannot slip past either.
	proposalsDir := policy.DefaultProposalsDir(home)
	resolvedProposalsDir := policy.RealpathDeep(proposalsDir, "", home)
	candClean := filepath.Clean(policy.ExpandHome(*candidateOut, home))
	candReal := policy.RealpathDeep(*candidateOut, "", home)
	if policy.IsUnder(candClean, proposalsDir) || policy.IsUnder(candClean, resolvedProposalsDir) ||
		policy.IsUnder(candReal, proposalsDir) || policy.IsUnder(candReal, resolvedProposalsDir) {
		fmt.Fprintf(stderr, "agent-guardrails: propose: --candidate-out %s must not be inside %s\n", *candidateOut, proposalsDir)
		return 1
	}

	// The candidate copy must also never be the policy itself: overwriting
	// the active policy would rewrite the very file the draft was built
	// from. Compare the clean and absolute forms of both paths, plus the
	// symlink-resolved form, so a symlinked parent directory cannot slip
	// past either.
	policyExpanded := policy.ExpandHome(*policyPath, home)
	policyAbs, _ := filepath.Abs(policyExpanded)
	policyClean := policy.RealpathDeep(*policyPath, "", home)
	if candClean == policyAbs || candClean == filepath.Clean(policyExpanded) || candReal == policyClean {
		fmt.Fprintf(stderr, "agent-guardrails: propose: --candidate-out %s must not be the policy file %s\n", *candidateOut, *policyPath)
		return 1
	}

	// A missing policy file seeds the default policy with a fresh UpdatedAt
	// per run, so repeated runs without init would draft different bytes
	// under the same proposal ID. Zero the timestamp when the policy is not
	// on disk so the draft is deterministic; the file itself is never
	// created or modified here.
	_, statErr := os.Stat(policyExpanded)

	existing, err := policy.LoadOrDefault(*policyPath, home)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: propose: %v\n", err)
		return 1
	}
	if statErr != nil && os.IsNotExist(statErr) {
		existing.UpdatedAt = time.Time{}
	}

	opts := miner.Options{
		AGYDir:        *agyDir,
		OMPDir:        *ompDir,
		Home:          home,
		EnableLLM:     *llm,
		BasaltURL:     defaultBasaltURL,
		BasaltKeyFile: policy.ExpandHome(defaultBasaltKeyFile, home),
	}
	report, err := miner.Mine(context.Background(), opts, existing)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: propose: %v\n", err)
		return 1
	}

	draft := existing
	draft.LearnedRules = append(append([]policy.Rule{}, existing.LearnedRules...), report.CandidateRules...)

	sub := propose.Submission{
		BaseURL:        *hostOpsURL,
		TokenFile:      *tokenFile,
		CandidateRules: report.CandidateRules,
		AGYSessions:    report.AGYSessions,
		OMPSessions:    report.OMPSessions,
		TotalToolCalls: report.TotalToolCalls,
		SensitiveHits:  report.SensitiveHits,
		LLMSummary:     report.LLMSummary,
		PolicyPath:     *policyPath,
		Diff:           policy.DiffSummary(existing, draft),
	}

	// --dry-run is strictly side-effect-free: no candidate copy, no
	// proposals directory, no snapshot, no submission. The candidate
	// binding comes from PreviewSnapshot, so the printed proposal carries
	// the sha the on-disk snapshot already holds — or the sha a fresh
	// publish would bind — without touching the filesystem.
	if *dryRun {
		if len(report.CandidateRules) == 0 {
			fmt.Fprintln(stdout, "no new candidate rules")
			return 0
		}
		preview := propose.BuildProposal(sub)
		snapshotPath := filepath.Join(proposalsDir, preview.ID+".json")
		sha, _, err := policy.PreviewSnapshot(snapshotPath, draft)
		if err != nil {
			fmt.Fprintf(stderr, "agent-guardrails: propose: preview snapshot: %v\n", err)
			return 1
		}
		sub.CandidatePath = snapshotPath
		sub.CandidateSHA256 = sha
		out, err := json.MarshalIndent(propose.BuildProposal(sub), "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "agent-guardrails: propose: encode proposal: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(out))
		return 0
	}

	if err := policy.Save(*candidateOut, draft); err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: propose: save candidate policy: %v\n", err)
		return 1
	}

	// A repeat run over an unchanged corpus yields no new rules: report it
	// and leave the immutable proposals directory untouched.
	if len(report.CandidateRules) == 0 {
		fmt.Fprintln(stdout, "no new candidate rules")
		return 0
	}

	// The proposal ID is a deterministic digest of the rule IDs and diff, so
	// it is known before the snapshot is written. Publish the immutable
	// snapshot under it: an identical snapshot is reused untouched, a
	// differing one is a conflict that fails the run without touching the
	// file or submitting.
	preview := propose.BuildProposal(sub)
	snapshotPath := filepath.Join(proposalsDir, preview.ID+".json")
	sha, _, err := policy.PublishSnapshot(snapshotPath, draft)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: propose: publish snapshot: %v\n", err)
		return 1
	}

	// Bind the submission to the snapshot it was built from.
	sub.CandidatePath = snapshotPath
	sub.CandidateSHA256 = sha

	proposal, err := propose.Submit(context.Background(), sub)
	if err != nil {
		if errors.Is(err, propose.ErrDuplicateProposal) {
			fmt.Fprintf(stdout, "proposal %s already submitted (unchanged)\n", preview.ID)
			return 0
		}
		fmt.Fprintf(stderr, "agent-guardrails: propose: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "submitted proposal %s (%d candidate rules)\n", proposal.ID, len(report.CandidateRules))
	return 0
}

// proposalIDRe accepts only snapshot-safe IDs: no path separators, no "..".
var proposalIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func runApply(args []string, home string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", policy.DefaultPolicyPath(home), "policy file path")
	candidate := fs.String("candidate", "", "candidate policy file to apply")
	proposalID := fs.String("proposal-id", "", "saved proposal snapshot ID to apply")
	expectedSHA := fs.String("expected-sha256", "", "expected sha256 of the candidate file")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if (*candidate == "") == (*proposalID == "") {
		fmt.Fprintln(stderr, "agent-guardrails: apply: exactly one of --candidate or --proposal-id is required")
		return 2
	}

	candPath := *candidate
	if *proposalID != "" {
		if !proposalIDRe.MatchString(*proposalID) || strings.Contains(*proposalID, "..") {
			fmt.Fprintf(stderr, "agent-guardrails: apply: invalid proposal ID %q\n", *proposalID)
			return 2
		}
		candPath = filepath.Join(policy.DefaultProposalsDir(home), *proposalID+".json")
	}

	applied, diff, err := policy.ApplyCandidate(*policyPath, candPath, *expectedSHA, home)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: apply: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "applied policy to %s (%d learned rules)\n%s\n", *policyPath, len(applied.LearnedRules), diff)
	return 0
}

func runStatus(args []string, home string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", policy.DefaultPolicyPath(home), "policy file path")
	eventsPath := fs.String("events", audit.DefaultEventsPath(home), "audit events file")
	limit := fs.Int("limit", 10, "recent events to show")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	p, err := policy.LoadOrDefault(*policyPath, home)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: status: %v\n", err)
		return 1
	}
	stats, err := audit.Summarize(*eventsPath, *limit)
	if err != nil {
		fmt.Fprintf(stderr, "agent-guardrails: status: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "policy: %s\n", *policyPath)
	fmt.Fprintf(stdout, "mode: %s\n", p.Mode)
	fmt.Fprintf(stdout, "hard gates: %d, learned rules: %d\n", len(p.HardGates), len(p.LearnedRules))
	fmt.Fprintf(stdout, "audit events: %d total (allow %d, ask %d, force_ask %d, deny %d, audit hits %d)\n",
		stats.Total, stats.Allow, stats.Ask, stats.ForceAsk, stats.Deny, stats.AuditHits)
	if len(stats.ByRule) > 0 {
		fmt.Fprintln(stdout, "by rule:")
		keys := make([]string, 0, len(stats.ByRule))
		for k := range stats.ByRule {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(stdout, "  %s: %d\n", k, stats.ByRule[k])
		}
	}
	if len(stats.Recent) > 0 {
		fmt.Fprintln(stdout, "recent events:")
		for _, ev := range stats.Recent {
			fmt.Fprintf(stdout, "  %s %s/%s %s %s\n", ev.TS, ev.Harness, ev.Tool,
				ev.EffectiveDecision, ev.Reason)
		}
	}
	return 0
}
