package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func tempPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "events.jsonl")
}

func TestConcurrentAppends(t *testing.T) {
	path := tempPath(t)
	lg := NewLogger(path)

	const goroutines, perG = 8, 25
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for range perG {
				ev := Event{
					Harness:   "test",
					SessionID: "s",
					Tool:      "bash",
					Decision:  "allow",
					Reason:    "concurrent",
				}
				if err := lg.Append(ev); err != nil {
					t.Errorf("append: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != goroutines*perG {
		t.Fatalf("got %d lines, want %d", len(lines), goroutines*perG)
	}
	for i, ln := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("line %d not valid JSON: %v", i, err)
		}
		if ev.TS == "" {
			t.Fatalf("line %d missing ts", i)
		}
	}
}

func TestRedact(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Authorization: Bearer abc123XYZ-._~", "Authorization: Bearer [REDACTED]"},
		{"key sk-proj-AbCdEf1234567890 used", "key sk-[REDACTED] used"},
		{"ghp_abcdefABCDEF0123456789abcdef", "[REDACTED]"},
		{"AIzaSyA1234567890abcdefghijklmnop", "[REDACTED]"},
		{"xoxb-123456789012-abcdefABCDEF", "[REDACTED]"},
		{"token=aGVsbG8gd29ybGQhIGV4YW1wbGUgc3RyaW5n", "token=[REDACTED]"},
		{"password=0123456789abcdef0123456789abcdef", "password=[REDACTED]"},
		{"no secrets here", "no secrets here"},
	}
	for _, c := range cases {
		if got := Redact(c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAppendRedactsReason(t *testing.T) {
	path := tempPath(t)
	lg := NewLogger(path)
	if err := lg.Append(Event{Reason: "Bearer tok1234567890abc"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Bearer [REDACTED]") {
		t.Fatalf("reason not redacted: %s", data)
	}
	if strings.Contains(string(data), "tok1234567890abc") {
		t.Fatalf("secret leaked: %s", data)
	}
}

func TestAppendRedactsAllStringFields(t *testing.T) {
	path := tempPath(t)
	lg := NewLogger(path)
	ev := Event{
		TS:                "Bearer ts-tok1234567890ABC",
		Harness:           "sk-harness-AbCdEf1234567890",
		SessionID:         "sess-ghp_abcdefABCDEF0123456789abcdef",
		Cwd:               "/home/x/token=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF0123",
		Tool:              "AIzaSyD1234567890abcdefghij",
		Decision:          "xoxb-123456789012-decisionpart",
		EffectiveDecision: "Bearer ed-tok1234567890ZYX",
		RuleID:            "gho_ruleidABCDEF0123456789abcd",
		Category:          "token=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		Reason:            "Bearer reason-tok1234567890abc",
	}
	if err := lg.Append(ev); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"ts-tok1234567890ABC",
		"sk-harness-AbCdEf1234567890",
		"ghp_abcdefABCDEF0123456789abcdef",
		"abcdefghijklmnopqrstuvwxyz0123456789ABCDEF0123",
		"AIzaSyD1234567890abcdefghij",
		"xoxb-123456789012-decisionpart",
		"ed-tok1234567890ZYX",
		"gho_ruleidABCDEF0123456789abcd",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		"reason-tok1234567890abc",
	} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret %q leaked: %s", secret, data)
		}
	}
}

func TestAppendTightensExistingFilePerms(t *testing.T) {
	path := tempPath(t)
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	lg := NewLogger(path)
	if err := lg.Append(Event{Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("file perms = %04o, want 0600", got)
	}
}

func TestSummarizeMissingFile(t *testing.T) {
	st, err := Summarize(filepath.Join(t.TempDir(), "nope", "events.jsonl"), 5)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 0 || st.Recent != nil || st.ByRule == nil {
		t.Fatalf("expected empty stats, got %+v", st)
	}
}

func TestSummarizeCounts(t *testing.T) {
	path := tempPath(t)
	lg := NewLogger(path)
	events := []Event{
		{Decision: "allow", RuleID: "r1"},
		{Decision: "allow", RuleID: "r1"},
		{Decision: "ask", RuleID: "r2"},
		{Decision: "force_ask", RuleID: "r3"},
		{Decision: "deny", RuleID: "r4"},
		{Decision: "allow", RuleID: "r1", AuditOnly: true},
	}
	for _, ev := range events {
		if err := lg.Append(ev); err != nil {
			t.Fatal(err)
		}
	}
	// corrupt + blank lines must be tolerated
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("\n{\"ts\":\"broken\n")
	// oversized line (> 4MB read buffer) must be skipped cleanly, not error
	if _, err := f.WriteString(strings.Repeat("a", 5*1024*1024) + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()

	st, err := Summarize(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 6 {
		t.Errorf("Total = %d, want 6", st.Total)
	}
	if st.Allow != 3 || st.Ask != 1 || st.ForceAsk != 1 || st.Deny != 1 {
		t.Errorf("decision counts wrong: %+v", st)
	}
	if st.AuditHits != 1 {
		t.Errorf("AuditHits = %d, want 1", st.AuditHits)
	}
	if st.ByRule["r1"] != 3 {
		t.Errorf("ByRule[r1] = %d, want 3", st.ByRule["r1"])
	}
	if len(st.Recent) != 3 {
		t.Fatalf("Recent len = %d, want 3", len(st.Recent))
	}
	if st.Recent[0].Decision != "force_ask" {
		t.Errorf("Recent not last-3: %+v", st.Recent)
	}
}

func TestAppendMatchedTargets(t *testing.T) {
	path := tempPath(t)
	lg := NewLogger(path)

	// Empty/nil MatchedTargets: omitempty must drop the key entirely.
	if err := lg.Append(Event{Reason: "plain allow"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "matched_targets") {
		t.Fatalf("empty MatchedTargets emitted matched_targets: %s", data)
	}

	// Populated with secret-bearing targets: redacted on disk, caller
	// slice untouched, zero secret substrings anywhere in the file.
	targets := []string{
		`curl -H "Authorization: Bearer secret1234567890" https://x`,
		`token=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF`,
	}
	orig := append([]string(nil), targets...)
	if err := lg.Append(Event{Decision: "ask", Reason: "matched", MatchedTargets: targets}); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("events = %d lines, want 2", len(lines))
	}
	if strings.Contains(lines[0], "matched_targets") {
		t.Fatalf("first line emitted matched_targets: %s", lines[0])
	}
	if !strings.Contains(lines[1], "matched_targets") {
		t.Fatalf("second line missing matched_targets: %s", lines[1])
	}
	if !strings.Contains(lines[1], "Bearer [REDACTED]") {
		t.Fatalf("bearer target not redacted: %s", lines[1])
	}
	if !strings.Contains(lines[1], "token=[REDACTED]") {
		t.Fatalf("token target not redacted: %s", lines[1])
	}
	for _, secret := range []string{"secret1234567890", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("secret %q leaked: %s", secret, data)
		}
	}
	if !reflect.DeepEqual(targets, orig) {
		t.Fatalf("caller slice mutated: got %v, want %v", targets, orig)
	}

	// allow events never carry matched_targets, even when populated.
	allowTargets := []string{"should-omit"}
	allowOrig := append([]string(nil), allowTargets...)
	if err := lg.Append(Event{Decision: "allow", Reason: "allow with targets", MatchedTargets: allowTargets}); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("events = %d lines, want 3", len(lines))
	}
	if strings.Contains(lines[2], "matched_targets") {
		t.Fatalf("allow line emitted matched_targets: %s", lines[2])
	}
	if !reflect.DeepEqual(allowTargets, allowOrig) {
		t.Fatalf("caller slice mutated: got %v, want %v", allowTargets, allowOrig)
	}
}

func TestDefaultEventsPath(t *testing.T) {
	got := DefaultEventsPath("/home/x")
	want := filepath.Join("/home/x", ".local", "share", "agent-guardrails", "events.jsonl")
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
