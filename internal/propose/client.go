// Package propose submits learned guardrail rules to host-ops as change
// proposals. It is stdlib-only and depends solely on internal/policy.
package propose

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"agent-guardrails/internal/policy"
)

const (
	// DefaultBaseURL is the host-ops console endpoint.
	DefaultBaseURL = "http://127.0.0.1:18505"
	// DefaultTokenFile is the host-ops bearer token location.
	DefaultTokenFile = "~/.config/host-ops/auth.token"
	// EnvTokenFile overrides DefaultTokenFile when set.
	EnvTokenFile = "HOST_OPS_TOKEN_FILE"

	proposalSource   = "agent-guardrails"
	proposalCategory = "guardrail_policy"
	idPrefix         = "ag-policy-"
	bodySnippetMax   = 256
)

// Submission carries everything a proposal run learned in one pass.
type Submission struct {
	BaseURL        string // default http://127.0.0.1:18505
	TokenFile      string // default ~/.config/host-ops/auth.token or HOST_OPS_TOKEN_FILE
	CandidateRules []policy.Rule
	AGYSessions    int
	OMPSessions    int
	TotalToolCalls int
	SensitiveHits  int
	LLMSummary     string
	PolicyPath     string
	Diff           string
	// CandidatePath and CandidateSHA256 point at the immutable snapshot the
	// candidate policy was saved to, so host-ops can fetch and verify it.
	CandidatePath   string
	CandidateSHA256 string
}

// ErrDuplicateProposal marks a proposal host-ops already holds: the local
// run is unchanged and need not be retried.
var ErrDuplicateProposal = errors.New("host-ops: duplicate proposal")

// HostOpsProposal mirrors host-ops/internal/types.Proposal JSON fields.
type HostOpsProposal struct {
	ID        string         `json:"id"`
	Source    string         `json:"source"`
	Category  string         `json:"category"`
	Title     string         `json:"title"`
	Summary   string         `json:"summary"`
	Diff      string         `json:"diff"`
	Evidence  map[string]any `json:"evidence,omitempty"`
	Status    string         `json:"status"`
	CreatedAt time.Time      `json:"created_at"`
}

// BuildProposal renders a Submission into a host-ops proposal. The ID is a
// deterministic digest of the sorted candidate rule IDs plus the diff, so
// repeated runs over an unchanged candidate set deduplicate in host-ops.
func BuildProposal(sub Submission) HostOpsProposal {
	ids := make([]string, 0, len(sub.CandidateRules))
	for _, r := range sub.CandidateRules {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)

	sum := sha256.Sum256([]byte(strings.Join(ids, ",") + "\n" + sub.Diff))
	id := idPrefix + hex.EncodeToString(sum[:])[:12]

	mode := "audit"
	if len(sub.CandidateRules) > 0 && sub.CandidateRules[0].Mode != "" {
		mode = sub.CandidateRules[0].Mode
	}

	ruleList := "none"
	if len(ids) > 0 {
		ruleList = strings.Join(ids, ", ")
	}

	evidence := map[string]any{
		"executor":         "agent_guardrails",
		"agy_sessions":     sub.AGYSessions,
		"omp_sessions":     sub.OMPSessions,
		"total_tool_calls": sub.TotalToolCalls,
		"sensitive_hits":   sub.SensitiveHits,
		"candidate_count":  len(sub.CandidateRules),
		"policy_path":      sub.PolicyPath,
	}
	if sub.LLMSummary != "" {
		evidence["llm_summary"] = sub.LLMSummary
	}
	if sub.CandidatePath != "" {
		evidence["candidate_path"] = sub.CandidatePath
	}
	if sub.CandidateSHA256 != "" {
		evidence["candidate_sha256"] = sub.CandidateSHA256
	}

	return HostOpsProposal{
		ID:       id,
		Source:   proposalSource,
		Category: proposalCategory,
		Title: fmt.Sprintf("guardrails: review %d learned rule(s) (%d AGY / %d OMP sessions)",
			len(sub.CandidateRules), sub.AGYSessions, sub.OMPSessions),
		Summary: fmt.Sprintf("%d learned rule(s) in %s mode over %d tool calls: %s",
			len(sub.CandidateRules), mode, sub.TotalToolCalls, ruleList),
		Diff:      sub.Diff,
		Evidence:  evidence,
		Status:    "pending",
		CreatedAt: time.Now().UTC(),
	}
}

// Submit builds the proposal and POSTs it to host-ops. It expects 201 Created
// (or 200 OK); an empty body yields the locally built proposal.
func Submit(ctx context.Context, sub Submission) (HostOpsProposal, error) {
	proposal := BuildProposal(sub)

	token, err := readToken(sub)
	if err != nil {
		return HostOpsProposal{}, err
	}

	base := strings.TrimRight(sub.BaseURL, "/")
	if base == "" {
		base = DefaultBaseURL
	}

	body, err := json.Marshal(proposal)
	if err != nil {
		return HostOpsProposal{}, fmt.Errorf("host-ops: marshal proposal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/proposals", bytes.NewReader(body))
	if err != nil {
		return HostOpsProposal{}, fmt.Errorf("host-ops: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	resp, err := client.Do(req)
	if err != nil {
		return HostOpsProposal{}, fmt.Errorf("host-ops: post proposal: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return HostOpsProposal{}, fmt.Errorf("host-ops: read response: %w", err)
	}

	if resp.StatusCode == http.StatusConflict ||
		(resp.StatusCode == http.StatusBadRequest &&
			strings.Contains(strings.ToLower(string(respBody)), "duplicate id")) {
		return proposal, ErrDuplicateProposal
	}

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		snippet := strings.TrimSpace(string(respBody))
		if len(snippet) > bodySnippetMax {
			snippet = snippet[:bodySnippetMax] + "…"
		}
		return HostOpsProposal{}, fmt.Errorf("host-ops: unexpected status %d: %s", resp.StatusCode, snippet)
	}

	if len(bytes.TrimSpace(respBody)) == 0 {
		return proposal, nil
	}

	var returned HostOpsProposal
	if err := json.Unmarshal(respBody, &returned); err != nil {
		return HostOpsProposal{}, fmt.Errorf("host-ops: decode response: %w", err)
	}
	return returned, nil
}

// readToken resolves and reads the bearer token. The token value never
// appears in returned errors.
func readToken(sub Submission) (string, error) {
	home, _ := os.UserHomeDir()
	path := sub.TokenFile
	if path == "" {
		path = os.Getenv(EnvTokenFile)
	}
	if path == "" {
		if home == "" {
			return "", fmt.Errorf("host-ops: resolve home for token file")
		}
		path = DefaultTokenFile
	}
	path = policy.ExpandHome(path, home)

	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("host-ops: read token file %s: %w", path, err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("host-ops: token file %s is empty", path)
	}
	return token, nil
}
