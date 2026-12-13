package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-guardrails/internal/audit"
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
