package propose

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agent-guardrails/internal/policy"
)

func sampleSubmission() Submission {
	return Submission{
		CandidateRules: []policy.Rule{
			{ID: "rule-b", Mode: "audit"},
			{ID: "rule-a", Mode: "audit"},
		},
		AGYSessions:    3,
		OMPSessions:    5,
		TotalToolCalls: 120,
		SensitiveHits:  1,
		LLMSummary:     "two audit rules from recent sessions",
		PolicyPath:     "~/.config/agent-guardrails/policy.json",
		Diff:           "+rule-b\n+rule-a\n",
	}
}

func TestBuildProposalDeterministicID(t *testing.T) {
	sub := sampleSubmission()

	first := BuildProposal(sub)
	second := BuildProposal(sub)

	if first.ID != second.ID {
		t.Fatalf("IDs differ across identical runs: %q vs %q", first.ID, second.ID)
	}
	if !strings.HasPrefix(first.ID, "ag-policy-") {
		t.Fatalf("ID missing prefix: %q", first.ID)
	}
	if len(first.ID) != len("ag-policy-")+12 {
		t.Fatalf("ID digest not 12 hex chars: %q", first.ID)
	}

	changed := sub
	changed.Diff = "+rule-c\n"
	if BuildProposal(changed).ID == first.ID {
		t.Fatal("ID did not change with a different diff")
	}

	if first.Source != "agent-guardrails" || first.Category != "guardrail_policy" {
		t.Fatalf("wrong source/category: %q/%q", first.Source, first.Category)
	}
	wantTitle := "guardrails: review 2 learned rule(s) (3 AGY / 5 OMP sessions)"
	if first.Title != wantTitle {
		t.Fatalf("title = %q, want %q", first.Title, wantTitle)
	}
	if !strings.Contains(first.Summary, "rule-a") || !strings.Contains(first.Summary, "rule-b") {
		t.Fatalf("summary missing rule IDs: %q", first.Summary)
	}
	if !strings.Contains(first.Summary, "audit") || !strings.Contains(first.Summary, "120") {
		t.Fatalf("summary missing mode or tool-call count: %q", first.Summary)
	}
	if first.Status != "pending" {
		t.Fatalf("status = %q, want pending", first.Status)
	}
	if first.Diff != sub.Diff {
		t.Fatalf("diff not carried through")
	}

	ev := first.Evidence
	if ev["agy_sessions"] != 3 || ev["omp_sessions"] != 5 ||
		ev["total_tool_calls"] != 120 || ev["sensitive_hits"] != 1 ||
		ev["candidate_count"] != 2 || ev["policy_path"] != sub.PolicyPath {
		t.Fatalf("evidence mismatch: %#v", ev)
	}
	if ev["llm_summary"] != sub.LLMSummary {
		t.Fatalf("llm_summary missing from evidence: %#v", ev)
	}

	noSummary := sub
	noSummary.LLMSummary = ""
	if _, ok := BuildProposal(noSummary).Evidence["llm_summary"]; ok {
		t.Fatal("llm_summary present in evidence when empty")
	}
}

func TestSubmitMissingTokenDoesNotLeak(t *testing.T) {
	dir := t.TempDir()

	missing := filepath.Join(dir, "no-such-token")
	_, err := Submit(context.Background(), Submission{TokenFile: missing})
	if err == nil {
		t.Fatal("expected error for missing token file")
	}
	if !strings.Contains(err.Error(), missing) {
		t.Fatalf("error should name the token path: %v", err)
	}

	empty := filepath.Join(dir, "empty-token")
	if err := os.WriteFile(empty, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Submit(context.Background(), Submission{TokenFile: empty})
	if err == nil {
		t.Fatal("expected error for empty token file")
	}
	if strings.Contains(err.Error(), "  ") {
		t.Fatalf("error leaked token content: %v", err)
	}
}

func TestSubmitAgainstServer(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "auth.token")
	const token = "secret-token-value"
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotAuth, gotContentType string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/proposals" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		gotContentType = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &gotBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		echo := HostOpsProposal{
			ID:        "ag-policy-echoed000",
			Source:    "agent-guardrails",
			Category:  "guardrail_policy",
			Title:     "echo",
			Status:    "pending",
			CreatedAt: time.Now().UTC(),
		}
		_ = json.NewEncoder(w).Encode(echo)
	}))
	defer srv.Close()

	sub := sampleSubmission()
	sub.BaseURL = srv.URL
	sub.TokenFile = tokenFile

	got, err := Submit(context.Background(), sub)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}

	if gotAuth != "Bearer "+token {
		t.Fatalf("Authorization = %q, want Bearer %q", gotAuth, token)
	}
	if gotContentType != "application/json" {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
	if got.ID != "ag-policy-echoed000" {
		t.Fatalf("returned proposal ID = %q, want server echo", got.ID)
	}

	if gotBody["source"] != "agent-guardrails" || gotBody["category"] != "guardrail_policy" {
		t.Fatalf("body source/category wrong: %#v", gotBody)
	}
	if gotBody["status"] != "pending" {
		t.Fatalf("body status = %v", gotBody["status"])
	}
	ev, ok := gotBody["evidence"].(map[string]any)
	if !ok {
		t.Fatalf("body evidence missing: %#v", gotBody)
	}
	if ev["candidate_count"] != float64(2) || ev["total_tool_calls"] != float64(120) {
		t.Fatalf("body evidence mismatch: %#v", ev)
	}
}

func TestSubmitNon2xxError(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "auth.token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"queue full"}`, http.StatusInternalServerError)
	}))
	defer srv.Close()

	sub := sampleSubmission()
	sub.BaseURL = srv.URL
	sub.TokenFile = tokenFile

	_, err := Submit(context.Background(), sub)
	if err == nil {
		t.Fatal("expected error on 500")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("error missing status: %v", err)
	}
	if !strings.Contains(err.Error(), "queue full") {
		t.Fatalf("error missing body snippet: %v", err)
	}
}
