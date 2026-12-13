package policy

import (
	"os"
	"path/filepath"
	"strings"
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
