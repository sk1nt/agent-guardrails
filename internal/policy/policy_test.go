package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func testHome(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func req(tool string, args map[string]any, interactive bool) CheckRequest {
	return CheckRequest{ToolName: tool, Args: args, Interactive: interactive}
}

func TestDefaultPolicyShape(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)
	if p.Version != 1 || p.Mode != "audit" {
		t.Fatalf("version/mode: got %d/%s", p.Version, p.Mode)
	}
	if len(p.HardGates) != 5 {
		t.Fatalf("hard gates: got %d", len(p.HardGates))
	}
	ids := []string{"hard-legal-paths", "hard-secret-files", "hard-privilege-esc", "hard-catastrophic-rm", "hard-git-destructive"}
	for i, id := range ids {
		g := p.HardGates[i]
		if g.ID != id || g.Mode != "enforce" || g.Action != "force_ask" {
			t.Errorf("gate %d: got %s/%s/%s", i, g.ID, g.Mode, g.Action)
		}
	}
}

func TestExpandHome(t *testing.T) {
	home := "/home/rwest"
	if got := ExpandHome("~", home); got != home {
		t.Errorf("~: %s", got)
	}
	if got := ExpandHome("~/x/y", home); got != "/home/rwest/x/y" {
		t.Errorf("~/x/y: %s", got)
	}
	if got := ExpandHome("/abs", home); got != "/abs" {
		t.Errorf("/abs: %s", got)
	}
	if got := ExpandHome("rel", home); got != "rel" {
		t.Errorf("rel: %s", got)
	}
}

func TestIsUnderBoundary(t *testing.T) {
	if !IsUnder("/home/rwest/projects/legal/x", "/home/rwest/projects/legal") {
		t.Error("child not under root")
	}
	if !IsUnder("/home/rwest/projects/legal", "/home/rwest/projects/legal") {
		t.Error("root not under itself")
	}
	if IsUnder("/home/rwest/projects/legal2", "/home/rwest/projects/legal") {
		t.Error("legal2 must not match legal")
	}
	if IsUnder("/home/rwest", "/home/rwest/projects/legal") {
		t.Error("parent must not match")
	}
}

func TestRealpathDeepSymlinkEscape(t *testing.T) {
	home := testHome(t)
	base := t.TempDir()
	real := filepath.Join(base, "legal")
	if err := os.MkdirAll(real, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	got := RealpathDeep(link, "", home)
	if got != real {
		t.Errorf("symlink: got %s want %s", got, real)
	}
	// Missing tail re-attached through the symlink.
	got = RealpathDeep(filepath.Join(link, "case.docx"), "", home)
	if got != filepath.Join(real, "case.docx") {
		t.Errorf("symlink tail: got %s", got)
	}
	// Relative resolution against cwd.
	got = RealpathDeep("x", base, home)
	if got != filepath.Join(base, "x") {
		t.Errorf("relative: got %s", got)
	}
	// Tilde expansion.
	got = RealpathDeep("~/.ssh/id_ed25519", "", home)
	if got != filepath.Join(home, ".ssh", "id_ed25519") {
		t.Errorf("tilde: got %s", got)
	}
}

func TestHardLegalPaths(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)
	legal := filepath.Join(home, "projects", "legal")

	d := Evaluate(p, req("read", map[string]any{"Path": filepath.Join(legal, "case.docx")}, true), home)
	if d.RuleID != "hard-legal-paths" || d.EffectiveDecision != "force_ask" || d.Decision != "force_ask" {
		t.Fatalf("interactive: %+v", d)
	}
	d = Evaluate(p, req("read", map[string]any{"Path": filepath.Join(legal, "case.docx")}, false), home)
	if d.EffectiveDecision != "deny" {
		t.Fatalf("non-interactive: %+v", d)
	}
	// Sibling prefix must not fire.
	d = Evaluate(p, req("read", map[string]any{"Path": home + "/projects/legal2/x"}, true), home)
	if d.RuleID == "hard-legal-paths" {
		t.Fatalf("legal2 fired: %+v", d)
	}
	// Tilde form fires too.
	d = Evaluate(p, req("read", map[string]any{"Path": "~/projects/legal/x"}, true), home)
	if d.RuleID != "hard-legal-paths" {
		t.Fatalf("tilde legal: %+v", d)
	}
}

func TestHardSecretFiles(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)

	d := Evaluate(p, req("read", map[string]any{"Path": "~/.ssh/id_ed25519"}, true), home)
	if d.RuleID != "hard-secret-files" {
		t.Fatalf("secret: %+v", d)
	}
	// Public key excluded.
	d = Evaluate(p, req("read", map[string]any{"Path": "~/.ssh/id_ed25519.pub"}, true), home)
	if d.RuleID == "hard-secret-files" {
		t.Fatalf("pub fired: %+v", d)
	}
	// Other globs.
	for _, path := range []string{"~/.aws/credentials", "~/.netrc", "~/.ssh/authorized_keys"} {
		d = Evaluate(p, req("read", map[string]any{"Path": path}, true), home)
		if d.RuleID != "hard-secret-files" {
			t.Errorf("%s: %+v", path, d)
		}
	}
	// Benign path passes.
	d = Evaluate(p, req("read", map[string]any{"Path": "~/notes.txt"}, true), home)
	if d.RuleID != "" {
		t.Fatalf("benign fired: %+v", d)
	}
}

func TestPrivEscAndChains(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)

	cases := []string{
		"sudo id",
		"echo ok && sudo id",
		"ls; sudo id",
		"cat x | sudo tee y",
		"FOO=bar sudo id",
		"env sudo id",
		"command sudo id",
		"doas ls",
		"pkexec apt install x",
	}
	for _, cmd := range cases {
		d := Evaluate(p, req("bash", map[string]any{"command": cmd}, true), home)
		if d.RuleID != "hard-privilege-esc" {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
	// Benign commands pass.
	for _, cmd := range []string{"ls -la", "echo ok && cat x", "git status"} {
		d := Evaluate(p, req("bash", map[string]any{"command": cmd}, true), home)
		if d.RuleID != "" {
			t.Errorf("%q fired: %+v", cmd, d)
		}
	}
}

func TestCatastrophicRm(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)
	proj := filepath.Join(home, "projects", "proj")
	if err := os.MkdirAll(proj, 0755); err != nil {
		t.Fatal(err)
	}

	// Fires: roots and ancestors.
	for _, cmd := range []string{"rm -rf /", "rm -rf ~", "rm -rf /home", "rm -rf /etc", "rm -rf --recursive /usr"} {
		d := Evaluate(p, req("bash", map[string]any{"command": cmd}, true), home)
		if d.RuleID != "hard-catastrophic-rm" {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
	// Ancestor of cwd fires.
	d := Evaluate(p, CheckRequest{ToolName: "bash", Args: map[string]any{"command": "rm -rf .."}, Cwd: proj, Interactive: true}, home)
	if d.RuleID != "hard-catastrophic-rm" {
		t.Errorf("ancestor rm: %+v", d)
	}

	// Must NOT fire.
	benign := []string{
		"rm -rf bin",
		"rm -rf ~/scratch/tmp",
		"rm file.txt",
		"rm -r ./tmp",
	}
	for _, cmd := range benign {
		d := Evaluate(p, CheckRequest{ToolName: "bash", Args: map[string]any{"command": cmd}, Cwd: proj, Interactive: true}, home)
		if d.RuleID == "hard-catastrophic-rm" {
			t.Errorf("%q fired: %+v", cmd, d)
		}
	}

	// mkfs, dd of=/dev, shred outside scratch.
	for _, cmd := range []string{"mkfs.ext4 /dev/sdb1", "dd if=x of=/dev/sda", "shred /etc/hosts"} {
		d := Evaluate(p, req("bash", map[string]any{"command": cmd}, true), home)
		if d.RuleID != "hard-catastrophic-rm" {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
	d = Evaluate(p, req("bash", map[string]any{"command": "shred ~/scratch/x"}, true), home)
	if d.RuleID != "" {
		t.Errorf("shred scratch fired: %+v", d)
	}
}

func TestGitDestructive(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)
	proj := filepath.Join(home, "projects", "proj")
	scratch := filepath.Join(home, "scratch")

	fires := []string{
		"git push --force",
		"git push -f origin main",
		"git push --force-with-lease",
		"git reset --hard HEAD~1",
		"git clean -fd",
		"git clean -fdx",
	}
	for _, cmd := range fires {
		d := Evaluate(p, CheckRequest{ToolName: "bash", Args: map[string]any{"command": cmd}, Cwd: proj, Interactive: true}, home)
		if d.RuleID != "hard-git-destructive" {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
	benign := []string{
		"git push",
		"git push origin main",
		"git status",
		"git clean -n",
	}
	for _, cmd := range benign {
		d := Evaluate(p, CheckRequest{ToolName: "bash", Args: map[string]any{"command": cmd}, Cwd: proj, Interactive: true}, home)
		if d.RuleID == "hard-git-destructive" {
			t.Errorf("%q fired: %+v", cmd, d)
		}
	}
	// clean -fd inside scratch does not fire.
	d := Evaluate(p, CheckRequest{ToolName: "bash", Args: map[string]any{"command": "git clean -fd"}, Cwd: scratch, Interactive: true}, home)
	if d.RuleID == "hard-git-destructive" {
		t.Errorf("scratch clean fired: %+v", d)
	}
}

func TestLearnedRulesAudit(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)
	p.Mode = "audit"
	p.LearnedRules = []Rule{{
		ID:              "learned-no-curl",
		Category:        "network",
		Action:          "deny",
		Mode:            "enforce",
		Tools:           []string{"bash"},
		CommandPatterns: []string{"curl"},
		Reason:          "observed no curl usage",
	}}

	d := Evaluate(p, req("bash", map[string]any{"command": "curl https://x"}, true), home)
	if !d.AuditOnly || d.EffectiveDecision != "allow" || d.RuleID != "learned-no-curl" {
		t.Fatalf("audit learned: %+v", d)
	}
	// Tool filter.
	d = Evaluate(p, req("read", map[string]any{"Path": "~/x"}, true), home)
	if d.RuleID != "" {
		t.Fatalf("tool filter leaked: %+v", d)
	}
	// Enforce policy + enforce rule, non-interactive deny.
	p.Mode = "enforce"
	d = Evaluate(p, req("bash", map[string]any{"command": "curl x"}, false), home)
	if d.EffectiveDecision != "deny" || d.AuditOnly {
		t.Fatalf("enforce learned: %+v", d)
	}
}

func TestDefaultAllow(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)
	d := Evaluate(p, req("read", map[string]any{"Path": "~/notes.txt"}, true), home)
	if d.Decision != "allow" || d.EffectiveDecision != "allow" || d.RuleID != "" {
		t.Fatalf("default: %+v", d)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	home := testHome(t)
	path := DefaultPolicyPath(home)
	if path != filepath.Join(home, ".config", "agent-guardrails", "policy.json") {
		t.Fatalf("path: %s", path)
	}
	p := DefaultPolicy(home)
	p.LearnedRules = append(p.LearnedRules, Rule{ID: "x", Category: "c", Action: "ask", Mode: "audit", Reason: "r"})
	if err := Save(path, p); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("file mode: %v", fi.Mode().Perm())
	}
	got, err := LoadOrDefault(path, home)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.LearnedRules) != 1 || got.LearnedRules[0].ID != "x" {
		t.Fatalf("round trip: %+v", got)
	}
	// Missing file yields default.
	got, err = LoadOrDefault(filepath.Join(home, "nope", "policy.json"), home)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.HardGates) != 5 {
		t.Fatalf("default on missing: %+v", got)
	}
}

func TestDiffSummary(t *testing.T) {
	home := testHome(t)
	oldP := DefaultPolicy(home)
	newP := DefaultPolicy(home)
	newP.Mode = "enforce"
	newP.LearnedRules = append(newP.LearnedRules, Rule{ID: "new-rule", Category: "c", Action: "ask", Mode: "audit", Reason: "r"})
	s := DiffSummary(oldP, newP)
	if !strings.Contains(s, "mode: audit -> enforce") || !strings.Contains(s, "learned_rules: +new-rule") {
		t.Fatalf("diff: %s", s)
	}
	if s := DiffSummary(oldP, oldP); s != "no changes" {
		t.Fatalf("no-change: %s", s)
	}
}
func TestRedirectGates(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)

	d := Evaluate(p, req("bash", map[string]any{"command": "echo k >~/.ssh/authorized_keys"}, true), home)
	if d.RuleID != "hard-secret-files" {
		t.Errorf("glued secret redirect: %+v", d)
	}
	d = Evaluate(p, req("bash", map[string]any{"command": "cat x>~/projects/legal/a"}, true), home)
	if d.RuleID != "hard-legal-paths" {
		t.Errorf("glued legal redirect: %+v", d)
	}
	// fd redirects must not split segments or fire gates.
	d = Evaluate(p, req("bash", map[string]any{"command": "make 2>&1 | tee log"}, true), home)
	if d.RuleID != "" {
		t.Errorf("2>&1 fired: %+v", d)
	}
	for _, cmd := range []string{"cat x >>~/projects/legal/a", "cat x 2>>log", "cat x &>~/projects/legal/a", "cat x &>>log", "cat x >&2"} {
		d = Evaluate(p, req("bash", map[string]any{"command": cmd}, true), home)
		if cmd == "cat x >>~/projects/legal/a" || cmd == "cat x &>~/projects/legal/a" {
			if d.RuleID != "hard-legal-paths" {
				t.Errorf("%q: %+v", cmd, d)
			}
			continue
		}
		if d.RuleID != "" {
			t.Errorf("%q fired: %+v", cmd, d)
		}
	}
}

func TestWrapperHeads(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)

	for _, cmd := range []string{
		"/usr/bin/sudo id",
		"bash -c 'sudo id'",
		"sh -c 'sudo id'",
		"timeout 5 sudo id",
		"timeout -k 5 10 sudo id",
		"nohup sudo id",
		"exec sudo id",
		"time sudo id",
		"stdbuf -oL sudo id",
		"nice -n 5 sudo id",
		"xargs -I{} sudo id",
	} {
		d := Evaluate(p, req("bash", map[string]any{"command": cmd}, true), home)
		if d.RuleID != "hard-privilege-esc" {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
	// Inner script paths are collected too.
	d := Evaluate(p, req("bash", map[string]any{"command": "sh -c 'cat ~/projects/legal/x'"}, true), home)
	if d.RuleID != "hard-legal-paths" {
		t.Errorf("sh -c legal: %+v", d)
	}

	d = Evaluate(p, req("bash", map[string]any{"command": "/bin/rm -rf ~"}, true), home)
	if d.RuleID != "hard-catastrophic-rm" {
		t.Errorf("/bin/rm: %+v", d)
	}
	d = Evaluate(p, req("bash", map[string]any{"command": "/usr/bin/git push -f"}, true), home)
	if d.RuleID != "hard-git-destructive" {
		t.Errorf("/usr/bin/git: %+v", d)
	}
}

func TestCmdCwdArg(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)

	d := Evaluate(p, CheckRequest{
		ToolName:    "bash",
		Args:        map[string]any{"command": "cat legal/brief.md", "Cwd": filepath.Join(home, "projects", "farol-systems")},
		Cwd:         home,
		Interactive: true,
	}, home)
	if d.RuleID != "hard-legal-paths" {
		t.Errorf("Cwd arg: %+v", d)
	}
	// Same command with the session cwd instead resolves outside legal.
	d = Evaluate(p, CheckRequest{
		ToolName:    "bash",
		Args:        map[string]any{"command": "cat legal/brief.md"},
		Cwd:         home,
		Interactive: true,
	}, home)
	if d.RuleID == "hard-legal-paths" {
		t.Errorf("session cwd fired: %+v", d)
	}
}

func TestRmGlob(t *testing.T) {
	home := testHome(t)
	p := DefaultPolicy(home)

	for _, cmd := range []string{"rm -rf /*", "rm -rf ~/*"} {
		d := Evaluate(p, req("bash", map[string]any{"command": cmd}, true), home)
		if d.RuleID != "hard-catastrophic-rm" {
			t.Errorf("%q: %+v", cmd, d)
		}
	}
	d := Evaluate(p, req("bash", map[string]any{"command": "rm -rf ~/scratch/*"}, true), home)
	if d.RuleID != "" {
		t.Errorf("scratch glob fired: %+v", d)
	}
}

func TestCommandHeads(t *testing.T) {
	cases := []struct {
		cmd  string
		want []string
	}{
		{"cd /repo && systemctl status foo", []string{"systemctl"}},
		{"env FOO=1 timeout 5s sudo id", []string{"sudo"}},
		{"cd /repo", []string{"cd"}},
		{"cd /repo && git status | grep foo && systemctl status bar", []string{"git", "grep", "systemctl"}},
		{"cd /a && export X=1", []string{"cd"}},
		{"", nil},
	}
	for _, c := range cases {
		got := CommandHeads(c.cmd)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("CommandHeads(%q) = %v, want %v", c.cmd, got, c.want)
		}
	}
}

func TestValidateCandidate(t *testing.T) {
	home := testHome(t)
	existing := DefaultPolicy(home)

	good := DefaultPolicy(home)
	good.LearnedRules = []Rule{{ID: "ws-baseline-x", Action: "allow", Mode: "audit", Reason: "r"}}
	if err := ValidateCandidate(existing, good); err != nil {
		t.Fatalf("valid candidate rejected: %v", err)
	}

	missing := DefaultPolicy(home)
	missing.HardGates = missing.HardGates[:4]
	if err := ValidateCandidate(existing, missing); err == nil {
		t.Fatal("missing hard gate accepted")
	}

	weakenedMode := DefaultPolicy(home)
	weakenedMode.HardGates[0].Mode = "audit"
	if err := ValidateCandidate(existing, weakenedMode); err == nil {
		t.Fatal("audit-mode hard gate accepted")
	}

	weakenedAction := DefaultPolicy(home)
	weakenedAction.HardGates[0].Action = "allow"
	if err := ValidateCandidate(existing, weakenedAction); err == nil {
		t.Fatal("allow-action hard gate accepted")
	}

	dup := DefaultPolicy(home)
	dup.LearnedRules = []Rule{
		{ID: "x", Action: "allow", Mode: "audit"},
		{ID: "x", Action: "allow", Mode: "audit"},
	}
	if err := ValidateCandidate(existing, dup); err == nil {
		t.Fatal("duplicate learned rule accepted")
	}

	badAction := DefaultPolicy(home)
	badAction.LearnedRules = []Rule{{ID: "x", Action: "explode", Mode: "audit"}}
	if err := ValidateCandidate(existing, badAction); err == nil {
		t.Fatal("invalid learned action accepted")
	}

	badMode := DefaultPolicy(home)
	badMode.LearnedRules = []Rule{{ID: "x", Action: "allow", Mode: "sometimes"}}
	if err := ValidateCandidate(existing, badMode); err == nil {
		t.Fatal("invalid learned mode accepted")
	}

	badVersion := DefaultPolicy(home)
	badVersion.Version = 0
	if err := ValidateCandidate(existing, badVersion); err == nil {
		t.Fatal("version 0 accepted")
	}

	badPolicyMode := DefaultPolicy(home)
	badPolicyMode.Mode = "nope"
	if err := ValidateCandidate(existing, badPolicyMode); err == nil {
		t.Fatal("invalid policy mode accepted")
	}
}

func TestValidateCandidateHardGateCoverage(t *testing.T) {
	home := testHome(t)
	existing := DefaultPolicy(home)

	// A custom existing gate must survive: the candidate cannot drop it.
	existingCustom := DefaultPolicy(home)
	existingCustom.HardGates = append(existingCustom.HardGates, Rule{
		ID: "hard-custom", Category: "custom", Action: "force_ask", Mode: "enforce",
		PathPrefixes: []string{"~/secret-dir"},
	})
	if err := ValidateCandidate(existingCustom, DefaultPolicy(home)); err == nil {
		t.Fatal("missing custom hard gate accepted")
	}
	customKept := DefaultPolicy(home)
	customKept.HardGates = append(customKept.HardGates, existingCustom.HardGates[len(existingCustom.HardGates)-1])
	if err := ValidateCandidate(existingCustom, customKept); err != nil {
		t.Fatalf("custom gate kept rejected: %v", err)
	}

	// Narrowing a default gate's match coverage is rejected.
	narrowPrefixes := DefaultPolicy(home)
	narrowPrefixes.HardGates[0].PathPrefixes = []string{"~/projects/legal"}
	if err := ValidateCandidate(existing, narrowPrefixes); err == nil {
		t.Fatal("narrowed path prefixes accepted")
	}
	narrowPatterns := DefaultPolicy(home)
	narrowPatterns.HardGates[2].CommandPatterns = []string{"sudo"}
	if err := ValidateCandidate(existing, narrowPatterns); err == nil {
		t.Fatal("narrowed command patterns accepted")
	}
	narrowGlobs := DefaultPolicy(home)
	narrowGlobs.HardGates[1].PathGlobs = []string{"~/.ssh/id_*"}
	if err := ValidateCandidate(existing, narrowGlobs); err == nil {
		t.Fatal("narrowed path globs accepted")
	}

	// An all-tools gate cannot be narrowed to specific tools; a tool-scoped
	// gate cannot drop a tool.
	toolsNarrowed := DefaultPolicy(home)
	toolsNarrowed.HardGates[0].Tools = []string{"bash"}
	if err := ValidateCandidate(existing, toolsNarrowed); err == nil {
		t.Fatal("all-tools gate narrowed to tools accepted")
	}
	toolScoped := DefaultPolicy(home)
	toolScoped.HardGates = append(toolScoped.HardGates, Rule{
		ID: "hard-tool-scope", Category: "custom", Action: "force_ask", Mode: "enforce",
		Tools: []string{"bash", "write"},
	})
	existingToolScoped := DefaultPolicy(home)
	existingToolScoped.HardGates = toolScoped.HardGates
	droppedTool := DefaultPolicy(home)
	droppedTool.HardGates = append(droppedTool.HardGates, Rule{
		ID: "hard-tool-scope", Category: "custom", Action: "force_ask", Mode: "enforce",
		Tools: []string{"bash"},
	})
	if err := ValidateCandidate(existingToolScoped, droppedTool); err == nil {
		t.Fatal("dropped tool accepted")
	}

	// deny cannot be weakened to force_ask; force_ask may be strengthened
	// to deny.
	strong := DefaultPolicy(home)
	strong.HardGates[0].Action = "deny"
	if err := ValidateCandidate(strong, DefaultPolicy(home)); err == nil {
		t.Fatal("deny weakened to force_ask accepted")
	}
	weakened := DefaultPolicy(home)
	weakened.HardGates[0].Action = "force_ask"
	if err := ValidateCandidate(strong, weakened); err == nil {
		t.Fatal("deny kept as force_ask accepted")
	}
	strengthened := DefaultPolicy(home)
	strengthened.HardGates[0].Action = "deny"
	if err := ValidateCandidate(existing, strengthened); err != nil {
		t.Fatalf("force_ask strengthened to deny rejected: %v", err)
	}

	// Category must not drift.
	catDrift := DefaultPolicy(home)
	catDrift.HardGates[0].Category = "other"
	if err := ValidateCandidate(existing, catDrift); err == nil {
		t.Fatal("changed hard gate category accepted")
	}

	// Duplicate and empty hard gate IDs are rejected.
	dupGates := DefaultPolicy(home)
	dupGates.HardGates = append(dupGates.HardGates, dupGates.HardGates[0])
	if err := ValidateCandidate(existing, dupGates); err == nil {
		t.Fatal("duplicate hard gate ID accepted")
	}
	emptyID := DefaultPolicy(home)
	emptyID.HardGates = append(emptyID.HardGates, Rule{Action: "deny", Mode: "enforce"})
	if err := ValidateCandidate(existing, emptyID); err == nil {
		t.Fatal("empty hard gate ID accepted")
	}
}

func TestApplyCandidateConcurrent(t *testing.T) {
	home := testHome(t)
	policyPath := filepath.Join(home, "policy.json")
	seed := DefaultPolicy(home)
	if err := Save(policyPath, seed); err != nil {
		t.Fatal(err)
	}

	type cand struct{ path, sha string }
	mk := func(id string) cand {
		t.Helper()
		c := DefaultPolicy(home)
		c.LearnedRules = []Rule{{ID: id, Action: "allow", Mode: "audit", Reason: "r"}}
		data, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(home, id+".json")
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		return cand{p, hex.EncodeToString(sum[:])}
	}
	cands := []cand{mk("rule-a"), mk("rule-b"), mk("rule-c"), mk("rule-d")}

	// Overlapping applies serialize on the lock: every one must succeed and
	// the final policy must be exactly one candidate, never a mix.
	var wg sync.WaitGroup
	errs := make([]error, len(cands))
	for i, c := range cands {
		wg.Add(1)
		go func(i int, c cand) {
			defer wg.Done()
			_, _, errs[i] = ApplyCandidate(policyPath, c.path, c.sha, home)
		}(i, c)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}

	got, err := LoadOrDefault(policyPath, home)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.LearnedRules) != 1 {
		t.Fatalf("learned rules = %+v, want exactly one", got.LearnedRules)
	}
	id := got.LearnedRules[0].ID
	if id != "rule-a" && id != "rule-b" && id != "rule-c" && id != "rule-d" {
		t.Errorf("final rule %q is not one of the candidates", id)
	}

	bakData, err := os.ReadFile(policyPath + ".bak")
	if err != nil {
		t.Fatalf("read bak: %v", err)
	}
	var bak Policy
	if err := json.Unmarshal(bakData, &bak); err != nil {
		t.Fatalf("bak corrupt: %v", err)
	}
	if len(bak.LearnedRules) > 1 {
		t.Errorf("bak learned rules = %+v, want at most one", bak.LearnedRules)
	}
}

func TestApplyCandidate(t *testing.T) {
	home := testHome(t)
	policyPath := filepath.Join(home, "policy.json")
	seed := DefaultPolicy(home)
	if err := Save(policyPath, seed); err != nil {
		t.Fatal(err)
	}

	cand := DefaultPolicy(home)
	cand.LearnedRules = []Rule{{ID: "ws-baseline-x", Action: "allow", Mode: "audit", Reason: "r"}}
	candPath := filepath.Join(home, "candidate.json")
	data, err := json.MarshalIndent(cand, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	gotSHA := hex.EncodeToString(sum[:])

	applied, diff, err := ApplyCandidate(policyPath, candPath, gotSHA, home)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(applied.LearnedRules) != 1 || applied.LearnedRules[0].ID != "ws-baseline-x" {
		t.Errorf("applied rules = %+v", applied.LearnedRules)
	}
	if applied.UpdatedAt.IsZero() {
		t.Error("applied UpdatedAt is zero")
	}
	if !strings.Contains(diff, "ws-baseline-x") {
		t.Errorf("diff missing rule: %q", diff)
	}

	bak := policyPath + ".bak"
	bakData, err := os.ReadFile(bak)
	if err != nil {
		t.Fatalf("read bak: %v", err)
	}
	var bakPolicy Policy
	if err := json.Unmarshal(bakData, &bakPolicy); err != nil {
		t.Fatal(err)
	}
	if len(bakPolicy.LearnedRules) != 0 {
		t.Errorf("bak has learned rules: %+v", bakPolicy.LearnedRules)
	}
	fi, err := os.Stat(bak)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("bak mode = %v, want 0600", fi.Mode().Perm())
	}

	fi, err = os.Stat(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("policy mode = %v, want 0600", fi.Mode().Perm())
	}
	newData, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	var newPolicy Policy
	if err := json.Unmarshal(newData, &newPolicy); err != nil {
		t.Fatal(err)
	}
	if len(newPolicy.LearnedRules) != 1 {
		t.Errorf("policy learned rules = %+v", newPolicy.LearnedRules)
	}

	// SHA mismatch: policy.json untouched, no new backup.
	before, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = ApplyCandidate(policyPath, candPath, "deadbeef", home)
	if err == nil {
		t.Fatal("SHA mismatch accepted")
	}
	if !strings.Contains(err.Error(), "sha256") {
		t.Errorf("error missing sha256: %v", err)
	}
	after, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("policy.json changed on SHA mismatch")
	}
}
