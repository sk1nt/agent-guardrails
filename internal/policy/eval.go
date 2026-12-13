package policy

import (
	"path/filepath"
	"strings"
)

// seg is one cleaned shell segment: tokens, raw tokens, and the head program.
type seg struct {
	clean []string
	raw   []string
	head  string
}

// CommandHeads returns the head program of each shell segment in cmd, in
// order, with shell-setup heads (cd, pushd, popd, export, set, unset, true,
// :) filtered out whenever at least one substantive head exists. If every
// segment is a setup head, only the first head is returned; with no heads at
// all, nil.
func CommandHeads(cmd string) []string {
	setup := map[string]bool{
		"cd": true, "pushd": true, "popd": true, "export": true,
		"set": true, "unset": true, "true": true, ":": true,
	}
	var heads []string
	for _, raw := range splitShellSegments(cmd) {
		clean := stripWrappers(raw)
		if len(clean) == 0 {
			continue
		}
		heads = append(heads, filepath.Base(clean[0]))
	}
	if len(heads) == 0 {
		return nil
	}
	var substantive []string
	for _, h := range heads {
		if !setup[h] {
			substantive = append(substantive, h)
		}
	}
	if len(substantive) > 0 {
		return substantive
	}
	return heads[:1]
}

// pathArgKeys are the tool-arg keys whose values are treated as paths.
var pathArgKeys = []string{
	"Path", "TargetFile", "DirectoryPath", "Cwd", "ScriptPath", "AbsolutePath",
	"path", "file_path", "cwd", "dir", "paths",
}

// cmdArgKeys are the tool-arg keys whose values are treated as shell commands.
var cmdArgKeys = []string{"CommandLine", "command", "cmd"}

// splitShellSegments splits a command line on ; && || | respecting single
// quotes, double quotes, and backslash escapes, and emits redirection
// operators (>, >>, <, <<, &>, &>>, >& — with an optional leading fd digit)
// as their own tokens. Each segment is its token list.
func splitShellSegments(cmd string) [][]string {
	var segs [][]string
	var cur []string
	var word strings.Builder
	inSingle, inDouble := false, false

	flushWord := func() {
		if word.Len() > 0 {
			cur = append(cur, word.String())
			word.Reset()
		}
	}
	flushSeg := func() {
		flushWord()
		if len(cur) > 0 {
			segs = append(segs, cur)
			cur = nil
		}
	}
	// emitRedirect appends the operator as its own token. A pure-digit word
	// (e.g. "2") is kept as the fd prefix; any other pending word is flushed
	// first so glued redirects like "x>file" split cleanly.
	emitRedirect := func(op string) {
		fd := ""
		if word.Len() > 0 {
			w := word.String()
			if isPureDigits(w) {
				fd = w
			} else {
				cur = append(cur, w)
			}
			word.Reset()
		}
		cur = append(cur, fd+op)
	}

	escaped := false
	runes := []rune(cmd)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case inSingle:
			if r == '\'' {
				inSingle = false
			} else {
				word.WriteRune(r)
			}
		case inDouble:
			switch r {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				word.WriteRune(r)
			}
		case r == '\\':
			escaped = true
		case r == '\'':
			inSingle = true
		case r == '"':
			inDouble = true
		case r == ' ' || r == '\t' || r == '\n':
			flushWord()
		case r == ';':
			flushSeg()
		case r == '|':
			flushSeg()
		case r == '&':
			// &> and &>> are redirect operators; && and a lone & split.
			if i+1 < len(runes) && runes[i+1] == '>' {
				op := "&>"
				i++
				if i+1 < len(runes) && runes[i+1] == '>' {
					op = "&>>"
					i++
				}
				emitRedirect(op)
			} else {
				flushSeg()
			}
		case r == '>':
			op := ">"
			if i+1 < len(runes) {
				if runes[i+1] == '>' {
					op = ">>"
					i++
				} else if runes[i+1] == '&' {
					op = ">&"
					i++
				}
			}
			emitRedirect(op)
		case r == '<':
			op := "<"
			if i+1 < len(runes) && runes[i+1] == '<' {
				op = "<<"
				i++
			}
			emitRedirect(op)
		default:
			word.WriteRune(r)
		}
	}
	flushSeg()
	return segs
}

// stripWrappers removes leading FOO=bar env assignments and command/env
// wrappers (command, env, nohup, exec, time, stdbuf, nice, timeout, xargs)
// so the head token is the real program.
func stripWrappers(tokens []string) []string {
	i := 0
	for i < len(tokens) {
		t := tokens[i]
		if isEnvAssign(t) {
			i++
			continue
		}
		switch t {
		case "command", "env":
			i++
			// env may carry flags and assignments before the program
			for i < len(tokens) && (strings.HasPrefix(tokens[i], "-") || isEnvAssign(tokens[i])) {
				i++
			}
			continue
		case "nohup", "exec", "time":
			i++
			continue
		case "stdbuf":
			i = skipStdbuf(tokens, i+1)
			continue
		case "nice":
			i = skipNice(tokens, i+1)
			continue
		case "timeout":
			i = skipTimeout(tokens, i+1)
			continue
		case "xargs":
			i = skipXargs(tokens, i+1)
			continue
		}
		break
	}
	return tokens[i:]
}

// skipStdbuf advances past stdbuf's -oL/-eL/-i0 glued flags and -o/-e/-i
// flags that take a separate value.
func skipStdbuf(tokens []string, i int) int {
	for i < len(tokens) {
		t := tokens[i]
		if !strings.HasPrefix(t, "-") {
			break
		}
		if len(t) > 2 {
			i++
			continue
		}
		i += 2
	}
	return i
}

// skipNice advances past nice's -n N and -N forms.
func skipNice(tokens []string, i int) int {
	for i < len(tokens) {
		t := tokens[i]
		if !strings.HasPrefix(t, "-") {
			break
		}
		if t == "-n" {
			i += 2
			continue
		}
		i++
	}
	return i
}

// skipTimeout advances past timeout flags (-k DUR, -s SIG, --preserve-status)
// and the positional duration argument.
func skipTimeout(tokens []string, i int) int {
	for i < len(tokens) {
		t := tokens[i]
		if !strings.HasPrefix(t, "-") {
			return i + 1 // positional duration
		}
		switch t {
		case "-k", "-s":
			i += 2
		case "--preserve-status":
			i++
		default:
			i++
		}
	}
	return i
}

// skipXargs advances past xargs flags, including the value-taking -I, -n,
// -P, -L, -d, -s and -E.
func skipXargs(tokens []string, i int) int {
	value := map[string]bool{"-I": true, "-n": true, "-P": true, "-L": true, "-d": true, "-s": true, "-E": true}
	for i < len(tokens) {
		t := tokens[i]
		if !strings.HasPrefix(t, "-") {
			break
		}
		if value[t] {
			i += 2
			continue
		}
		i++
	}
	return i
}

func isEnvAssign(t string) bool {
	eq := strings.IndexByte(t, '=')
	if eq <= 0 {
		return false
	}
	name := t[:eq]
	for j := range name {
		c := name[j]
		if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			continue
		}
		if j > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

// redirectTargets returns the tokens following a redirection operator in a raw
// segment (e.g. the path after ">" or "2>>"). Pure-digit targets (the "1" in
// "2>&1") and &-prefixed targets are fd references, not paths, and are skipped.
func redirectTargets(seg []string) []string {
	var out []string
	for i := range seg {
		if !isRedirectOp(seg[i]) || i+1 >= len(seg) {
			continue
		}
		tgt := seg[i+1]
		if isPureDigits(tgt) || strings.HasPrefix(tgt, "&") {
			continue
		}
		out = append(out, tgt)
	}
	return out
}

func isRedirectOp(t string) bool {
	s := strings.TrimLeft(t, "0123456789")
	switch s {
	case ">", ">>", "<", "<<", "&>", "&>>", ">&":
		return true
	}
	return false
}

// isPureDigits reports whether t is a non-empty run of ASCII digits.
func isPureDigits(t string) bool {
	if t == "" {
		return false
	}
	for i := range t {
		if t[i] < '0' || t[i] > '9' {
			return false
		}
	}
	return true
}

// pathLike reports whether a token is a path worth resolving.
func pathLike(t string) bool {
	return strings.Contains(t, "/") || strings.HasPrefix(t, "~")
}

// collectPaths gathers every path-like token and redirect target from the
// request's args and command lines, recursing into shell -c wrappers.
func collectPaths(req CheckRequest) []string {
	var raw []string
	for _, k := range pathArgKeys {
		v, ok := req.Args[k]
		if !ok {
			continue
		}
		raw = append(raw, argStrings(v)...)
	}
	for _, k := range cmdArgKeys {
		v, ok := req.Args[k]
		if !ok {
			continue
		}
		for _, s := range argStrings(v) {
			collectSegPaths(s, &raw)
		}
	}
	return raw
}

// collectSegPaths walks one command line's segments, collecting path-like
// tokens and redirect targets, and recurses into bash/sh/zsh/dash -c scripts.
func collectSegPaths(cmd string, raw *[]string) {
	for _, seg := range splitShellSegments(cmd) {
		for _, tok := range seg {
			if pathLike(tok) {
				*raw = append(*raw, tok)
			}
		}
		*raw = append(*raw, redirectTargets(seg)...)
		if script, ok := shellWrapperScript(stripWrappers(seg)); ok {
			collectSegPaths(script, raw)
		}
	}
}

// shellWrapperScript returns the script string when tokens are a
// bash/sh/zsh/dash -c invocation, and whether it found one.
func shellWrapperScript(tokens []string) (string, bool) {
	if len(tokens) == 0 {
		return "", false
	}
	switch filepath.Base(tokens[0]) {
	case "bash", "sh", "zsh", "dash":
	default:
		return "", false
	}
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if t == "-c" {
			if i+1 < len(tokens) {
				return tokens[i+1], true
			}
			return "", false
		}
		if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t, 'c') {
			if i+1 < len(tokens) {
				return tokens[i+1], true
			}
			return "", false
		}
	}
	return "", false
}

// firstNonEmptyArg returns the first non-empty string value among keys.
func firstNonEmptyArg(args map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := args[k]
		if !ok {
			continue
		}
		for _, s := range argStrings(v) {
			if s != "" {
				return s
			}
		}
	}
	return ""
}

func argStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Evaluate decides a CheckRequest against the policy. Hard gates run first in
// order; then learned rules; then the default allow.
func Evaluate(p Policy, req CheckRequest, home string) CheckDecision {
	home = ExpandHome("~", home)
	cwd := req.Cwd

	// The command's effective cwd: a Cwd/cwd tool arg wins over the session
	// cwd, so relative command tokens resolve where the command actually runs.
	cmdCwd := cwd
	if c := firstNonEmptyArg(req.Args, "Cwd", "cwd"); c != "" {
		cmdCwd = RealpathDeep(c, req.Cwd, home)
	}

	// Resolve every candidate path once against the effective cwd.
	var rawPaths []string
	rawPaths = append(rawPaths, collectPaths(req)...)
	resolved := make([]string, 0, len(rawPaths))
	for _, rp := range rawPaths {
		resolved = append(resolved, RealpathDeep(rp, cmdCwd, home))
	}

	// Pre-split command segments for the command gates, recursing into
	// shell -c wrappers so their heads are gated too.
	var segs []seg
	for _, k := range cmdArgKeys {
		v, ok := req.Args[k]
		if !ok {
			continue
		}
		for _, s := range argStrings(v) {
			appendSegs(s, &segs)
		}
	}

	for _, gate := range p.HardGates {
		if d, ok := evalHardGate(gate, p, req, home, cmdCwd, resolved, segs); ok {
			return d
		}
	}

	for _, rule := range p.LearnedRules {
		if d, ok := evalLearned(rule, p, req, home, cmdCwd, resolved, segs); ok {
			return d
		}
	}

	return CheckDecision{Decision: "allow", EffectiveDecision: "allow"}
}

// appendSegs splits a command line into segments, strips wrappers, records the
// head program by base name, and recurses into shell -c scripts.
func appendSegs(cmd string, segs *[]seg) {
	for _, raw := range splitShellSegments(cmd) {
		clean := stripWrappers(raw)
		si := seg{clean: clean, raw: raw}
		if len(clean) > 0 {
			si.head = filepath.Base(clean[0])
		}
		*segs = append(*segs, si)
		if script, ok := shellWrapperScript(clean); ok {
			appendSegs(script, segs)
		}
	}
}

func evalHardGate(gate Rule, p Policy, req CheckRequest, home, cwd string, resolved []string, segs []seg) (CheckDecision, bool) {
	switch gate.ID {
	case "hard-legal-paths":
		return matchPathGate(gate, req, home, cwd, resolved)
	case "hard-secret-files":
		return matchSecretGate(gate, req, home, resolved)
	case "hard-privilege-esc":
		return matchPrivGate(gate, req, segs)
	case "hard-catastrophic-rm":
		return matchRmGate(gate, req, home, cwd, resolved, segs)
	case "hard-git-destructive":
		return matchGitGate(gate, req, home, cwd, segs)
	}
	// Generic hard gate: exact command-head or path-prefix match.
	return matchGenericGate(gate, req, home, cwd, resolved, segs)
}

func matchPathGate(gate Rule, req CheckRequest, home, cwd string, resolved []string) (CheckDecision, bool) {
	for _, pre := range gate.PathPrefixes {
		root := RealpathDeep(pre, cwd, home)
		for _, rp := range resolved {
			if rp != "" && IsUnder(rp, root) {
				return forceAsk(gate, "path "+rp+" is under "+root, req.Interactive), true
			}
		}
	}
	return CheckDecision{}, false
}

func matchSecretGate(gate Rule, req CheckRequest, home string, resolved []string) (CheckDecision, bool) {
	for _, pre := range gate.PathPrefixes {
		root := RealpathDeep(pre, "", home)
		for _, rp := range resolved {
			if rp != "" && IsUnder(rp, root) {
				return forceAsk(gate, "path "+rp+" is under "+root, req.Interactive), true
			}
		}
	}
	for _, glob := range gate.PathGlobs {
		expanded := ExpandHome(glob, home)
		for _, rp := range resolved {
			if rp == "" {
				continue
			}
			if globMatches(expanded, rp) {
				return forceAsk(gate, "path "+rp+" matches "+glob, req.Interactive), true
			}
		}
	}
	return CheckDecision{}, false
}

// globMatches matches an expanded glob against a resolved path, excluding
// .pub public keys unless the glob itself names .pub.
func globMatches(glob, path string) bool {
	if strings.HasSuffix(path, ".pub") && !strings.HasSuffix(glob, ".pub") {
		return false
	}
	if ok, _ := filepath.Match(glob, path); ok {
		return true
	}
	return false
}

func matchPrivGate(gate Rule, req CheckRequest, segs []seg) (CheckDecision, bool) {
	for _, s := range segs {
		if s.head == "" {
			continue
		}
		for _, pat := range gate.CommandPatterns {
			if s.head == pat {
				return forceAsk(gate, "privilege escalation via "+s.head, req.Interactive), true
			}
		}
	}
	return CheckDecision{}, false
}

func matchRmGate(gate Rule, req CheckRequest, home, cwd string, resolved []string, segs []seg) (CheckDecision, bool) {
	scratch := RealpathDeep("~/scratch", "", home)
	cwdRes := RealpathDeep(cwd, "", home)
	nonScratchCwd := cwdRes != "" && !IsUnder(cwdRes, scratch)

	dangerRoots := []string{"/", home, RealpathDeep("~/projects", "", home), "/etc", "/usr", "/var", "/boot", "/home"}

	for _, s := range segs {
		if s.head == "" {
			continue
		}
		switch {
		case s.head == "rm" && hasRecursive(s.clean):
			for _, tgt := range nonFlagTokens(s.clean) {
				tr := RealpathDeep(tgt, cwdRes, home)
				// Glob targets (/*, /.*, bare *) delete a whole directory's
				// contents, so test the directory they live in, not the glob.
				if strings.HasSuffix(tgt, "/*") || strings.HasSuffix(tgt, "/.*") || tgt == "*" {
					dir := filepath.Dir(tr)
					if tgt == "*" {
						dir = cwdRes
					}
					for _, root := range dangerRoots {
						if dir != "" && dir == root {
							return forceAsk(gate, "recursive rm of "+dir+"/*", req.Interactive), true
						}
					}
					if nonScratchCwd && dir != "" && IsUnder(cwdRes, dir) {
						return forceAsk(gate, "recursive rm of ancestor "+dir+" of cwd", req.Interactive), true
					}
				}
				for _, root := range dangerRoots {
					if tr != "" && tr == root {
						return forceAsk(gate, "recursive rm of "+tr, req.Interactive), true
					}
				}
				if nonScratchCwd && tr != "" && IsUnder(cwdRes, tr) {
					return forceAsk(gate, "recursive rm of ancestor "+tr+" of cwd", req.Interactive), true
				}
			}
		case strings.HasPrefix(s.head, "mkfs"):
			return forceAsk(gate, "mkfs invocation "+s.head, req.Interactive), true
		case s.head == "dd":
			for _, tok := range s.clean {
				if strings.HasPrefix(tok, "of=") && strings.HasPrefix(strings.TrimPrefix(tok, "of="), "/dev/") {
					return forceAsk(gate, "dd raw write to "+tok, req.Interactive), true
				}
			}
		case s.head == "shred":
			for _, tgt := range nonFlagTokens(s.clean) {
				tr := RealpathDeep(tgt, cwdRes, home)
				if tr != "" && !IsUnder(tr, scratch) {
					return forceAsk(gate, "shred outside scratch: "+tr, req.Interactive), true
				}
			}
		}
	}
	return CheckDecision{}, false
}

func hasRecursive(tokens []string) bool {
	for _, t := range tokens {
		if t == "--recursive" {
			return true
		}
		if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") {
			if strings.ContainsRune(t, 'r') || strings.ContainsRune(t, 'R') {
				return true
			}
		}
	}
	return false
}

func nonFlagTokens(tokens []string) []string {
	var out []string
	for _, t := range tokens {
		if strings.HasPrefix(t, "-") {
			continue
		}
		out = append(out, t)
	}
	// drop the head program itself
	if len(out) > 0 {
		out = out[1:]
	}
	return out
}

func matchGitGate(gate Rule, req CheckRequest, home, cwd string, segs []seg) (CheckDecision, bool) {
	scratch := RealpathDeep("~/scratch", "", home)
	cwdRes := RealpathDeep(cwd, "", home)
	outsideScratch := cwdRes == "" || !IsUnder(cwdRes, scratch)

	for _, s := range segs {
		if s.head != "git" {
			continue
		}
		sub, rest := gitSubcommand(s.clean)
		switch sub {
		case "push":
			if hasGitFlag(rest, "-f", "--force", "--force-with-lease") {
				return forceAsk(gate, "git push --force", req.Interactive), true
			}
		case "reset":
			if hasGitFlag(rest, "--hard") {
				return forceAsk(gate, "git reset --hard", req.Interactive), true
			}
		case "clean":
			if (hasGitFlag(rest, "-f", "--force") || hasCombinedF(rest)) && (hasGitFlag(rest, "-d", "-x") || hasCombinedFDX(rest)) && outsideScratch {
				return forceAsk(gate, "git clean -fdx outside scratch", req.Interactive), true
			}
		}
	}
	return CheckDecision{}, false
}

// gitSubcommand returns the first non-flag token after "git" and the tokens
// that follow it.
func gitSubcommand(tokens []string) (string, []string) {
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if strings.HasPrefix(t, "-") {
			if t == "-C" && i+1 < len(tokens) {
				i++ // -C takes a path
			}
			continue
		}
		return t, tokens[i+1:]
	}
	return "", nil
}

func hasGitFlag(tokens []string, flags ...string) bool {
	set := map[string]bool{}
	for _, f := range flags {
		set[f] = true
	}
	for _, t := range tokens {
		if set[t] {
			return true
		}
	}
	return false
}

// hasCombinedF detects a combined short flag carrying f.
func hasCombinedF(tokens []string) bool {
	for _, t := range tokens {
		if !strings.HasPrefix(t, "-") || strings.HasPrefix(t, "--") {
			continue
		}
		if strings.ContainsRune(t, 'f') {
			return true
		}
	}
	return false
}

// hasCombinedFDX detects a combined short flag carrying f plus d or x.
func hasCombinedFDX(tokens []string) bool {
	for _, t := range tokens {
		if !strings.HasPrefix(t, "-") || strings.HasPrefix(t, "--") {
			continue
		}
		hasF, hasD := false, false
		for _, c := range t[1:] {
			if c == 'f' {
				hasF = true
			}
			if c == 'd' || c == 'x' {
				hasD = true
			}
		}
		if hasF && hasD {
			return true
		}
	}
	return false
}

func matchGenericGate(gate Rule, req CheckRequest, home, cwd string, resolved []string, segs []seg) (CheckDecision, bool) {
	for _, pre := range gate.PathPrefixes {
		root := RealpathDeep(pre, cwd, home)
		for _, rp := range resolved {
			if rp != "" && IsUnder(rp, root) {
				return forceAsk(gate, "path "+rp+" is under "+root, req.Interactive), true
			}
		}
	}
	for _, s := range segs {
		if s.head == "" {
			continue
		}
		for _, pat := range gate.CommandPatterns {
			if s.head == pat || strings.HasPrefix(s.head, pat) {
				return forceAsk(gate, "command "+s.head+" matches "+pat, req.Interactive), true
			}
		}
	}
	return CheckDecision{}, false
}

func evalLearned(rule Rule, p Policy, req CheckRequest, home, cwd string, resolved []string, segs []seg) (CheckDecision, bool) {
	if len(rule.Tools) > 0 && !containsString(rule.Tools, req.ToolName) {
		return CheckDecision{}, false
	}
	var matched []string
	for _, pre := range rule.PathPrefixes {
		root := RealpathDeep(pre, cwd, home)
		for _, rp := range resolved {
			if rp != "" && IsUnder(rp, root) {
				matched = append(matched, rp)
			}
		}
	}
	for _, glob := range rule.PathGlobs {
		expanded := ExpandHome(glob, home)
		for _, rp := range resolved {
			if rp != "" && globMatches(expanded, rp) {
				matched = append(matched, rp)
			}
		}
	}
	for _, s := range segs {
		joined := strings.Join(s.clean, " ")
		for _, pat := range rule.CommandPatterns {
			if (s.head != "" && strings.HasPrefix(s.head, pat)) || strings.Contains(joined, pat) {
				matched = append(matched, pat)
			}
		}
	}
	if len(matched) == 0 {
		return CheckDecision{}, false
	}

	if p.Mode == "audit" || rule.Mode == "audit" {
		return CheckDecision{
			Decision:          rule.Action,
			EffectiveDecision: "allow",
			RuleID:            rule.ID,
			Category:          rule.Category,
			Reason:            rule.Reason,
			AuditOnly:         true,
			MatchedTargets:    matched,
		}, true
	}

	eff := rule.Action
	if (rule.Action == "force_ask" || rule.Action == "ask") && !req.Interactive {
		eff = "deny"
	}
	return CheckDecision{
		Decision:          rule.Action,
		EffectiveDecision: eff,
		RuleID:            rule.ID,
		Category:          rule.Category,
		Reason:            rule.Reason,
		MatchedTargets:    matched,
	}, true
}

func forceAsk(gate Rule, reason string, interactive bool) CheckDecision {
	eff := "force_ask"
	if !interactive {
		eff = "deny"
	}
	return CheckDecision{
		Decision:          gate.Action,
		EffectiveDecision: eff,
		RuleID:            gate.ID,
		Category:          gate.Category,
		Reason:            reason,
	}
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
