// Package audit records guardrail decisions as JSONL events.
//
// Events are appended under an exclusive file lock so concurrent hook
// processes (AGY, OMP) never interleave JSONL lines.
package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Event is one guardrail decision record.
type Event struct {
	TS                string  `json:"ts"`
	Harness           string  `json:"harness"`
	SessionID         string  `json:"session_id"`
	Cwd               string  `json:"cwd"`
	Tool              string  `json:"tool"`
	Decision          string  `json:"decision"`
	EffectiveDecision string  `json:"effective_decision"`
	AuditOnly         bool    `json:"audit_only"`
	RuleID            string  `json:"rule_id"`
	Category          string  `json:"category"`
	Reason            string  `json:"reason"`
	LatencyMS         float64 `json:"latency_ms"`
}

// DefaultEventsPath returns the canonical events.jsonl location under home.
func DefaultEventsPath(home string) string {
	return filepath.Join(home, ".local", "share", "agent-guardrails", "events.jsonl")
}

var (
	reBearer   = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	reSkKey    = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{8,}\b`)
	reGH       = regexp.MustCompile(`\bgh[po]_[A-Za-z0-9]{20,}\b`)
	reGoogle   = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`)
	reSlack    = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{8,}\b`)
	reKeyValue = regexp.MustCompile(`(?i)\b(token|key|secret|password)=([A-Za-z0-9+/=]{32,}|[0-9a-fA-F]{32,})`)
)

// Redact scrubs secret-looking material from a string.
func Redact(s string) string {
	s = reBearer.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reSkKey.ReplaceAllString(s, "sk-[REDACTED]")
	s = reGH.ReplaceAllString(s, "[REDACTED]")
	s = reGoogle.ReplaceAllString(s, "[REDACTED]")
	s = reSlack.ReplaceAllString(s, "[REDACTED]")
	s = reKeyValue.ReplaceAllString(s, "${1}=[REDACTED]")
	return s
}

// Logger appends events to a JSONL file.
type Logger struct {
	path string
}

// NewLogger returns a Logger writing to path.
func NewLogger(path string) *Logger {
	return &Logger{path: path}
}

// Append writes one event as a JSON line under an exclusive lock.
func (l *Logger) Append(ev Event) error {
	if ev.TS == "" {
		ev.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ev.TS = Redact(ev.TS)
	ev.Harness = Redact(ev.Harness)
	ev.SessionID = Redact(ev.SessionID)
	ev.Cwd = Redact(ev.Cwd)
	ev.Tool = Redact(ev.Tool)
	ev.Decision = Redact(ev.Decision)
	ev.EffectiveDecision = Redact(ev.EffectiveDecision)
	ev.RuleID = Redact(ev.RuleID)
	ev.Category = Redact(ev.Category)
	ev.Reason = Redact(ev.Reason)

	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("audit: marshal: %w", err)
	}
	line = append(line, '\n')

	dir := filepath.Dir(l.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("audit: mkdir %s: %w", dir, err)
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit: open %s: %w", l.path, err)
	}
	defer f.Close()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("audit: flock: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	// Tighten pre-existing ledger files to 0600; parent dirs untouched.
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("audit: chmod %s: %w", l.path, err)
	}

	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	return nil
}

// Stats aggregates an events file.
type Stats struct {
	Total     int            `json:"total"`
	Allow     int            `json:"allow"`
	Ask       int            `json:"ask"`
	ForceAsk  int            `json:"force_ask"`
	Deny      int            `json:"deny"`
	AuditHits int            `json:"audit_hits"`
	ByRule    map[string]int `json:"by_rule"`
	Recent    []Event        `json:"recent"`
}

// Summarize reads path and returns aggregate counts plus the last
// recentLimit events. A missing file yields empty Stats and no error.
// Corrupt or blank lines are tolerated and skipped.
func Summarize(path string, recentLimit int) (Stats, error) {
	st := Stats{ByRule: map[string]int{}}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, fmt.Errorf("audit: open %s: %w", path, err)
	}
	defer f.Close()

	var ring []Event
	r := bufio.NewReaderSize(f, 4*1024*1024)
	for {
		line, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			// Oversized line: drain the remainder and skip it cleanly.
			for {
				_, derr := r.ReadSlice('\n')
				if derr == bufio.ErrBufferFull {
					continue
				}
				if derr != nil && derr != io.EOF {
					return st, fmt.Errorf("audit: read %s: %w", path, derr)
				}
				if derr == io.EOF {
					st.Recent = ring
					return st, nil
				}
				break
			}
			continue
		}
		if err != nil && err != io.EOF {
			return st, fmt.Errorf("audit: read %s: %w", path, err)
		}
		if len(line) > 0 {
			raw := strings.TrimSpace(string(line))
			if raw != "" {
				var ev Event
				if json.Unmarshal([]byte(raw), &ev) == nil {
					st.Total++
					switch ev.Decision {
					case "allow":
						st.Allow++
					case "ask":
						st.Ask++
					case "force_ask":
						st.ForceAsk++
					case "deny":
						st.Deny++
					}
					if ev.AuditOnly {
						st.AuditHits++
					}
					if ev.RuleID != "" {
						st.ByRule[ev.RuleID]++
					}
					if recentLimit > 0 {
						if len(ring) < recentLimit {
							ring = append(ring, ev)
						} else {
							ring = append(ring[1:], ev)
						}
					}
				}
			}
		}
		if err == io.EOF {
			break
		}
	}
	st.Recent = ring
	return st, nil
}
