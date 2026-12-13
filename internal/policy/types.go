// Package policy defines the guardrail policy contract: the on-disk policy
// shape, the default hard gates, and the evaluator that turns a tool call
// request into an allow / ask / deny decision.
package policy

import "time"

// Evidence records why a rule exists, gathered from corpus observation.
type Evidence struct {
	Sessions         int      `json:"sessions"`
	Calls            int      `json:"calls"`
	FirstSeen        string   `json:"first_seen,omitempty"`
	LastSeen         string   `json:"last_seen,omitempty"`
	SampleWorkspaces []string `json:"sample_workspaces,omitempty"`
	Note             string   `json:"note,omitempty"`
}

// WorkspaceBaseline is the observed usage profile of one workspace root.
type WorkspaceBaseline struct {
	Root        string   `json:"root"`
	Sessions    int      `json:"sessions"`
	ToolCalls   int      `json:"tool_calls"`
	TopCommands []string `json:"top_commands,omitempty"`
	WriteRoots  []string `json:"write_roots,omitempty"`
	LastSeen    string   `json:"last_seen,omitempty"`
}

// Rule is a single guardrail rule. Action is what the evaluator decides;
// Mode says whether the rule enforces or only audits.
type Rule struct {
	ID              string    `json:"id"`
	Category        string    `json:"category"`
	Action          string    `json:"action"` // "allow" | "ask" | "force_ask" | "deny"
	Mode            string    `json:"mode"`   // "enforce" | "audit"
	Tools           []string  `json:"tools,omitempty"`
	PathPrefixes    []string  `json:"path_prefixes,omitempty"`
	PathGlobs       []string  `json:"path_globs,omitempty"`
	CommandPatterns []string  `json:"command_patterns,omitempty"`
	Reason          string    `json:"reason"`
	Evidence        *Evidence `json:"evidence,omitempty"`
}

// Policy is the full guardrail policy: hard gates that always apply plus
// learned rules and per-workspace baselines.
type Policy struct {
	Version            int                          `json:"version"`
	Mode               string                       `json:"mode"` // "audit" | "enforce"
	UpdatedAt          time.Time                    `json:"updated_at"`
	HardGates          []Rule                       `json:"hard_gates"`
	LearnedRules       []Rule                       `json:"learned_rules"`
	WorkspaceBaselines map[string]WorkspaceBaseline `json:"workspace_baselines,omitempty"`
}

// CheckRequest is one tool call presented to the evaluator.
type CheckRequest struct {
	Harness     string
	SessionID   string
	Cwd         string
	ToolName    string
	Args        map[string]any
	Interactive bool
}

// CheckDecision is the evaluator's verdict on a CheckRequest.
type CheckDecision struct {
	Decision          string
	EffectiveDecision string
	RuleID            string
	Category          string
	Reason            string
	AuditOnly         bool
	MatchedTargets    []string
}
