package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultPolicyPath is where the policy lives: ~/.config/agent-guardrails/policy.json.
func DefaultPolicyPath(home string) string {
	return filepath.Join(ExpandHome("~", home), ".config", "agent-guardrails", "policy.json")
}

// LoadOrDefault reads the policy at path; a missing file yields DefaultPolicy.
func LoadOrDefault(path, home string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultPolicy(home), nil
		}
		return Policy{}, err
	}
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy %s: %w", path, err)
	}
	return p, nil
}

// Save writes the policy atomically: temp file + rename, 0700 dir, 0600 file.
func Save(path string, p Policy) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".policy-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Chmod(path, 0600)
}

// DiffSummary renders a short human-readable summary of what changed between
// two policies: mode, version, and added/removed rule IDs per group.
func DiffSummary(oldPolicy, newPolicy Policy) string {
	var b strings.Builder
	if oldPolicy.Mode != newPolicy.Mode {
		fmt.Fprintf(&b, "mode: %s -> %s\n", oldPolicy.Mode, newPolicy.Mode)
	}
	if oldPolicy.Version != newPolicy.Version {
		fmt.Fprintf(&b, "version: %d -> %d\n", oldPolicy.Version, newPolicy.Version)
	}
	writeGroup(&b, "hard_gates", oldPolicy.HardGates, newPolicy.HardGates)
	writeGroup(&b, "learned_rules", oldPolicy.LearnedRules, newPolicy.LearnedRules)
	if b.Len() == 0 {
		return "no changes"
	}
	return strings.TrimRight(b.String(), "\n")
}

func writeGroup(b *strings.Builder, label string, oldRules, newRules []Rule) {
	oldIDs := ruleIDSet(oldRules)
	newIDs := ruleIDSet(newRules)
	var added, removed []string
	for id := range newIDs {
		if !oldIDs[id] {
			added = append(added, id)
		}
	}
	for id := range oldIDs {
		if !newIDs[id] {
			removed = append(removed, id)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	if len(added) == 0 && len(removed) == 0 {
		return
	}
	fmt.Fprintf(b, "%s:", label)
	if len(added) > 0 {
		fmt.Fprintf(b, " +%s", strings.Join(added, " "))
	}
	if len(removed) > 0 {
		fmt.Fprintf(b, " -%s", strings.Join(removed, " "))
	}
	b.WriteByte('\n')
}

func ruleIDSet(rules []Rule) map[string]bool {
	m := make(map[string]bool, len(rules))
	for _, r := range rules {
		m[r.ID] = true
	}
	return m
}
