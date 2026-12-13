package policy

import (
	"path/filepath"
	"strings"
	"time"
)

// ExpandHome rewrites a leading "~" or "~/" to home. Other paths pass through.
func ExpandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// IsUnder reports whether child is root or lies below root. The boundary is
// the slash: /home/rwest/projects/legal2 is NOT under /home/rwest/projects/legal.
func IsUnder(child, root string) bool {
	child = filepath.Clean(child)
	root = filepath.Clean(root)
	if root == "/" {
		return child == "/" || strings.HasPrefix(child, "/")
	}
	root = strings.TrimRight(root, "/")
	return child == root || strings.HasPrefix(child, root+"/")
}

// RealpathDeep expands ~, resolves relative paths against cwd, then walks up
// to the deepest existing ancestor via filepath.EvalSymlinks and re-attaches
// the missing tail. This stops a symlink pointing into legal/ or ~/.ssh/ from
// bypassing a path gate on a not-yet-created target.
func RealpathDeep(rawPath, cwd, home string) string {
	if rawPath == "" {
		return ""
	}
	p := ExpandHome(rawPath, home)
	if !filepath.IsAbs(p) && cwd != "" {
		p = filepath.Join(cwd, p)
	}
	p = filepath.Clean(p)

	var missing []string
	cur := p
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			if len(missing) == 0 {
				return resolved
			}
			return filepath.Join(append([]string{resolved}, missing...)...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		missing = append([]string{filepath.Base(cur)}, missing...)
		cur = parent
	}
}

// DefaultPolicy returns the seeded policy: audit mode, five enforce hard gates.
func DefaultPolicy(home string) Policy {
	return Policy{
		Version:   1,
		Mode:      "audit",
		UpdatedAt: time.Now().UTC(),
		HardGates: []Rule{
			{
				ID:           "hard-legal-paths",
				Category:     "sensitive_path",
				Action:       "force_ask",
				Mode:         "enforce",
				PathPrefixes: []string{"~/projects/legal", "~/projects/farol-systems/legal", "~/wt/cos-module/legal", "~/research"},
				Reason:       "Confidential case materials and research corpus; never touch without an explicit ask.",
			},
			{
				ID:           "hard-secret-files",
				Category:     "secret_file",
				Action:       "force_ask",
				Mode:         "enforce",
				PathPrefixes: []string{"~/.gnupg/private-keys-v1.d"},
				PathGlobs: []string{
					"~/.ssh/id_*",
					"~/.ssh/authorized_keys",
					"~/.aws/credentials",
					"~/.config/host-ops/auth.token",
					"~/var/lib/fade-supervisor/basalt-api-key",
					"~/.gemini/antigravity-cli/antigravity-oauth-token",
					"~/.netrc",
				},
				Reason: "Private keys and credentials; public .pub keys are excluded.",
			},
			{
				ID:              "hard-privilege-esc",
				Category:        "privilege_escalation",
				Action:          "force_ask",
				Mode:            "enforce",
				CommandPatterns: []string{"sudo", "doas", "su", "pkexec", "visudo", "passwd", "chroot", "nsenter"},
				Reason:          "Privilege escalation requires a human in the loop.",
			},
			{
				ID:              "hard-catastrophic-rm",
				Category:        "catastrophic_rm",
				Action:          "force_ask",
				Mode:            "enforce",
				CommandPatterns: []string{"rm-catastrophic", "mkfs", "dd-dev", "shred-outside-scratch"},
				Reason:          "Recursive delete / format / raw write against a root, home, or system tree.",
			},
			{
				ID:              "hard-git-destructive",
				Category:        "git_destructive",
				Action:          "force_ask",
				Mode:            "enforce",
				CommandPatterns: []string{"git-force-push", "git-reset-hard", "git-clean-fdx"},
				Reason:          "Force push, reset --hard, and clean -fdx discard uncommitted work.",
			},
		},
	}
}
