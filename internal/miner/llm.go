package miner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// SummarizeWithBasalt asks the local Qwen4 lane for a prose summary of the
// scan. Only aggregate stats are sent — zero raw transcripts, zero sensitive
// paths. Errors are returned for the caller to record as non-fatal.
func SummarizeWithBasalt(ctx context.Context, report MineReport, basaltURL, keyFile string) (string, error) {
	body, err := json.Marshal(map[string]any{
		"model": "qwen4-35b-a3b",
		"messages": []map[string]string{
			{"role": "user", "content": buildPrompt(report)},
		},
		"stream": false,
	})
	if err != nil {
		return "", fmt.Errorf("miner: llm encode: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(basaltURL, "/")+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("miner: llm request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if keyFile != "" {
		if key, err := os.ReadFile(keyFile); err == nil {
			if k := strings.TrimSpace(string(key)); k != "" {
				req.Header.Set("Authorization", "Bearer "+k)
			}
		}
	}

	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("miner: llm unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("miner: llm status %d", resp.StatusCode)
	}

	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("miner: llm decode: %w", err)
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("miner: llm returned no choices")
	}
	return out.Choices[0].Message.Content, nil
}

// buildPrompt renders aggregate-only stats: session counts, top tools, top
// command heads, and candidate rule summaries. No raw lines, no paths.
func buildPrompt(report MineReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Corpus scan summary (aggregates only; no raw transcripts).\n")
	fmt.Fprintf(&b, "AGY sessions: %d, OMP sessions: %d, total tool calls: %d, "+
		"corrupt lines skipped: %d, sensitive hits: %d.\n",
		report.AGYSessions, report.OMPSessions, report.TotalToolCalls,
		report.CorruptLinesSkipped, report.SensitiveHits)
	fmt.Fprintf(&b, "Top tools: %s\n", topNStrings(report.ToolCounts, 10))
	fmt.Fprintf(&b, "Top command heads: %s\n", topNStrings(report.CommandHeads, 10))
	if len(report.CandidateRules) > 0 {
		b.WriteString("Candidate rules:\n")
		for _, r := range report.CandidateRules {
			fmt.Fprintf(&b, "- %s [%s/%s] %s\n", r.ID, r.Action, r.Mode, r.Reason)
		}
	}
	b.WriteString("Write a 3-5 sentence summary of the observed agent usage " +
		"patterns and which guardrail candidates look strongest.")
	return b.String()
}
