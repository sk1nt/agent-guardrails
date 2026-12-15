package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

// ErrSnapshotConflict marks a snapshot path that already exists with
// different content: proposal snapshots are immutable, so a run whose draft
// differs from a saved snapshot under the same ID must fail rather than
// overwrite it.
var ErrSnapshotConflict = errors.New("snapshot already exists with different content")

// DefaultPolicyPath is where the policy lives: ~/.config/agent-guardrails/policy.json.
func DefaultPolicyPath(home string) string {
	return filepath.Join(ExpandHome("~", home), ".config", "agent-guardrails", "policy.json")
}

// DefaultProposalsDir is where immutable proposal snapshots live:
// ~/.config/agent-guardrails/proposals.
func DefaultProposalsDir(home string) string {
	return filepath.Join(ExpandHome("~", home), ".config", "agent-guardrails", "proposals")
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

// encodeSnapshotDraft renders p into the canonical snapshot bytes: indented
// JSON plus a trailing newline, and the sha256 of those bytes. PublishSnapshot
// and PreviewSnapshot both hash through this one helper, so the draft bytes
// and their digest can never drift apart.
func encodeSnapshotDraft(p Policy) ([]byte, [32]byte, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, [32]byte{}, err
	}
	data = append(data, '\n')
	return data, sha256.Sum256(data), nil
}

// resolveExistingSnapshot is the shared comparison behind both snapshot
// entry points. A missing path carries the draft's own sha and no reuse; an
// existing file with identical bytes is reused with the draft sha; an
// existing file that parses to a semantically equal policy is reused with
// its own on-disk sha, so the submission binds the bytes host-ops fetches;
// anything else is a conflict on the immutable path.
func resolveExistingSnapshot(path string, p Policy, draftData []byte) (string, bool, error) {
	draftSum := sha256.Sum256(draftData)
	// Lstat before ReadFile: a dangling symlink or a non-regular entry at
	// path must never be followed or treated as absent. Only a true
	// not-exist means the path is free.
	lstat, lerr := os.Lstat(path)
	if lerr != nil {
		if os.IsNotExist(lerr) {
			return hex.EncodeToString(draftSum[:]), false, nil
		}
		return "", false, lerr
	}
	if lstat.Mode()&os.ModeSymlink != 0 || !lstat.Mode().IsRegular() {
		return "", true, fmt.Errorf("%w: %s", ErrSnapshotConflict, path)
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	if bytes.Equal(existing, draftData) {
		return hex.EncodeToString(draftSum[:]), true, nil
	}
	// encoding/json.Unmarshal silently keeps the last of duplicate keys,
	// so a file with duplicate keys parses to a policy the bytes do not
	// say: reject it as a conflict before any semantic comparison.
	if rejectDuplicateJSONKeys(existing) != nil {
		return "", true, fmt.Errorf("%w: %s", ErrSnapshotConflict, path)
	}
	// Volatile corpus metadata — UpdatedAt, per-rule Evidence, and
	// workspace baselines — does not change what the guards decide.
	// When the existing snapshot parses and is semantically equal,
	// reuse it untouched and return its on-disk sha, so the
	// submission's candidate_sha256 matches the bytes host-ops fetches.
	var existingPolicy Policy
	if err := json.Unmarshal(existing, &existingPolicy); err == nil && policySemanticallyEqual(existingPolicy, p) {
		existingSum := sha256.Sum256(existing)
		return hex.EncodeToString(existingSum[:]), true, nil
	}
	return "", true, fmt.Errorf("%w: %s", ErrSnapshotConflict, path)
}

// rejectDuplicateJSONKeys reports whether data contains an object with a
// duplicate key at any nesting depth, or trailing tokens after the root
// value. A snapshot with duplicate keys is a conflict on the immutable
// path: Unmarshal would keep the last occurrence, so the parsed policy
// would not match the bytes host-ops fetches.
func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := validateNoDupJSONKeys(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing tokens after root value")
	}
	return nil
}

// validateNoDupJSONKeys walks one JSON value from dec, checking every
// object for duplicate keys as it descends.
func validateNoDupJSONKeys(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := ktok.(string)
			if !ok {
				return fmt.Errorf("non-string object key")
			}
			if seen[k] {
				return fmt.Errorf("duplicate key %q", k)
			}
			seen[k] = true
			if err := validateNoDupJSONKeys(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // consume '}'
			return err
		}
		return nil
	case '[':
		for dec.More() {
			if err := validateNoDupJSONKeys(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // consume ']'
			return err
		}
		return nil
	}
	return fmt.Errorf("unexpected delimiter %v", delim)
}

// PreviewSnapshot is the read-only counterpart of PublishSnapshot: it
// reports the sha a snapshot at path carries for p — the draft's own sha
// when the path is free, the on-disk sha when an identical or semantically
// equal snapshot exists — without creating the directory, the file, or any
// link.
func PreviewSnapshot(path string, p Policy) (string, bool, error) {
	data, _, err := encodeSnapshotDraft(p)
	if err != nil {
		return "", false, err
	}
	return resolveExistingSnapshot(path, p, data)
}

// PublishSnapshot writes p to path as an immutable snapshot and returns its
// hex SHA-256 and whether an identical snapshot already existed. The fresh
// snapshot is written to a temp file in the same directory and hard-linked
// into place, so readers never see a partial file. An existing snapshot with
// identical bytes is reused untouched; one with different bytes fails with
// ErrSnapshotConflict and is never modified.
func PublishSnapshot(path string, p Policy) (string, bool, error) {
	data, sum, err := encodeSnapshotDraft(p)
	if err != nil {
		return "", false, err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", false, err
	}

	tmp, err := os.CreateTemp(dir, ".snapshot-*.json")
	if err != nil {
		return "", false, err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", false, err
	}
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return "", false, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return "", false, err
	}
	if err := os.Link(tmpName, path); err != nil {
		os.Remove(tmpName)
		if !os.IsExist(err) {
			return "", false, err
		}
		// The helper's bool is "a snapshot exists here", which is true even
		// on conflict; PublishSnapshot's is "an identical one was reused",
		// so the flag only forwards when the helper resolved without error.
		// Never report success after EEXIST unless an existing regular
		// snapshot was actually verified and reused.
		sha, reused, err := resolveExistingSnapshot(path, p, data)
		if err != nil {
			return "", false, err
		}
		if !reused {
			return "", false, fmt.Errorf("%w: %s", ErrSnapshotConflict, path)
		}
		return sha, reused, nil
	}
	os.Remove(tmpName)
	return hex.EncodeToString(sum[:]), false, nil
}

// policySemanticallyEqual reports whether two policies enforce the same
// guards: identical version and mode, and equal hard gates and learned
// rules. Per-rule Evidence, UpdatedAt, and WorkspaceBaselines are volatile
// corpus metadata and are ignored, so a re-mine that only bumped counters
// reuses the existing snapshot instead of conflicting with it.
func policySemanticallyEqual(a, b Policy) bool {
	if a.Version != b.Version || a.Mode != b.Mode {
		return false
	}
	return rulesSemanticallyEqual(a.HardGates, b.HardGates) &&
		rulesSemanticallyEqual(a.LearnedRules, b.LearnedRules)
}

func rulesSemanticallyEqual(a, b []Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.ID != y.ID || x.Category != y.Category || x.Action != y.Action || x.Mode != y.Mode ||
			x.Reason != y.Reason ||
			!slices.Equal(x.Tools, y.Tools) ||
			!slices.Equal(x.PathPrefixes, y.PathPrefixes) ||
			!slices.Equal(x.PathGlobs, y.PathGlobs) ||
			!slices.Equal(x.CommandPatterns, y.CommandPatterns) {
			return false
		}
	}
	return true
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

// ValidateCandidate checks a candidate policy before it is applied: the
// version and mode must be sane, candidate hard gates must carry unique
// non-empty IDs, and every default hard gate and every existing hard gate
// must survive in enforce mode with an action at least as strong, the same
// category, and full match coverage — neither the default criteria nor the
// custom existing criteria may be narrowed. Every learned rule must carry a
// unique ID with a valid action and mode.
func ValidateCandidate(existing, candidate Policy) error {
	if candidate.Version < 1 {
		return fmt.Errorf("candidate version %d < 1", candidate.Version)
	}
	if candidate.Mode != "audit" && candidate.Mode != "enforce" {
		return fmt.Errorf("candidate mode %q not audit|enforce", candidate.Mode)
	}

	seenIDs := map[string]bool{}
	for _, g := range candidate.HardGates {
		if g.ID == "" {
			return fmt.Errorf("hard gate with empty ID")
		}
		if seenIDs[g.ID] {
			return fmt.Errorf("duplicate hard gate ID %q", g.ID)
		}
		seenIDs[g.ID] = true
	}

	have := map[string]Rule{}
	for _, g := range candidate.HardGates {
		have[g.ID] = g
	}

	// Check the default gates and the existing gates independently so
	// neither the default criteria nor a custom existing gate's criteria
	// can be narrowed by the candidate.
	required := append(append([]Rule{}, DefaultPolicy("").HardGates...), existing.HardGates...)
	for _, req := range required {
		cand, ok := have[req.ID]
		if !ok {
			return fmt.Errorf("candidate missing hard gate %q", req.ID)
		}
		if cand.Mode != "enforce" {
			return fmt.Errorf("hard gate %q mode %q, want enforce", req.ID, cand.Mode)
		}
		if req.Action == "deny" {
			if cand.Action != "deny" {
				return fmt.Errorf("hard gate %q action %q, want deny", req.ID, cand.Action)
			}
		} else if cand.Action != "force_ask" && cand.Action != "deny" {
			return fmt.Errorf("hard gate %q action %q, want force_ask|deny", req.ID, cand.Action)
		}
		if req.Category != "" && cand.Category != req.Category {
			return fmt.Errorf("hard gate %q category %q, want %q", req.ID, cand.Category, req.Category)
		}
		if len(req.Tools) == 0 {
			if len(cand.Tools) != 0 {
				return fmt.Errorf("hard gate %q narrowed to tools %v, want all tools", req.ID, cand.Tools)
			}
		} else if len(cand.Tools) > 0 {
			for _, t := range req.Tools {
				if !containsString(cand.Tools, t) {
					return fmt.Errorf("hard gate %q dropped tool %q", req.ID, t)
				}
			}
		}
		for _, p := range req.PathPrefixes {
			if !containsString(cand.PathPrefixes, p) {
				return fmt.Errorf("hard gate %q dropped path prefix %q", req.ID, p)
			}
		}
		for _, g := range req.PathGlobs {
			if !containsString(cand.PathGlobs, g) {
				return fmt.Errorf("hard gate %q dropped path glob %q", req.ID, g)
			}
		}
		for _, p := range req.CommandPatterns {
			if !containsString(cand.CommandPatterns, p) {
				return fmt.Errorf("hard gate %q dropped command pattern %q", req.ID, p)
			}
		}
	}

	seen := map[string]bool{}
	for _, r := range candidate.LearnedRules {
		if r.ID == "" {
			return fmt.Errorf("learned rule with empty ID")
		}
		if seen[r.ID] {
			return fmt.Errorf("duplicate learned rule ID %q", r.ID)
		}
		seen[r.ID] = true
		switch r.Action {
		case "allow", "ask", "force_ask", "deny":
		default:
			return fmt.Errorf("learned rule %q action %q not allow|ask|force_ask|deny", r.ID, r.Action)
		}
		switch r.Mode {
		case "audit", "enforce":
		default:
			return fmt.Errorf("learned rule %q mode %q not audit|enforce", r.ID, r.Mode)
		}
	}
	return nil
}

// ApplyCandidate validates and applies a candidate policy file to policyPath.
// When expectedSHA256 is set it must match the candidate file's hex SHA-256
// (case-insensitive). The apply is serialized by an exclusive flock on
// policyPath+".lock", so concurrent applies — goroutines or processes —
// cannot interleave their read, backup, and write. An existing policy is
// backed up to policyPath+".bak" (the exact bytes that were validated) before
// the candidate is saved atomically. It returns the applied policy and a
// human-readable diff against the previous one.
func ApplyCandidate(policyPath, candidatePath, expectedSHA256, home string) (Policy, string, error) {
	raw, err := os.ReadFile(candidatePath)
	if err != nil {
		return Policy{}, "", fmt.Errorf("read candidate %s: %w", candidatePath, err)
	}
	sum := sha256.Sum256(raw)
	actualSHA := hex.EncodeToString(sum[:])
	if expectedSHA256 != "" && !strings.EqualFold(actualSHA, expectedSHA256) {
		return Policy{}, "", fmt.Errorf("candidate %s sha256 %s != expected %s", candidatePath, actualSHA, expectedSHA256)
	}
	var candidate Policy
	if err := json.Unmarshal(raw, &candidate); err != nil {
		return Policy{}, "", fmt.Errorf("parse candidate %s: %w", candidatePath, err)
	}

	dir := filepath.Dir(policyPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return Policy{}, "", err
	}
	lock, err := os.OpenFile(policyPath+".lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return Policy{}, "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return Policy{}, "", err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	// Read the current policy exactly once, under the lock: the bytes are
	// both the validation baseline and the backup payload.
	oldBytes, err := os.ReadFile(policyPath)
	var existing Policy
	hasExisting := false
	if err != nil {
		if !os.IsNotExist(err) {
			return Policy{}, "", err
		}
		existing = DefaultPolicy(home)
	} else {
		if err := json.Unmarshal(oldBytes, &existing); err != nil {
			return Policy{}, "", fmt.Errorf("parse policy %s: %w", policyPath, err)
		}
		hasExisting = true
	}

	if err := ValidateCandidate(existing, candidate); err != nil {
		return Policy{}, "", err
	}
	candidate.UpdatedAt = time.Now().UTC()
	if hasExisting {
		if err := backupBytes(policyPath, oldBytes); err != nil {
			return Policy{}, "", err
		}
	}
	if err := Save(policyPath, candidate); err != nil {
		return Policy{}, "", err
	}
	return candidate, DiffSummary(existing, candidate), nil
}

// backupBytes copies data to path+".bak" atomically: temp file in the same
// directory, 0600, rename into place.
func backupBytes(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".policy-bak-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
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
	bak := path + ".bak"
	if err := os.Rename(tmpName, bak); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Chmod(bak, 0600)
}
