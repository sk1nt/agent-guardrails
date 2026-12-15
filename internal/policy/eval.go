package policy

import (
	"path/filepath"
	"strconv"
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
				} else if runes[i+1] == '|' {
					op = ">|"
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
// segment (e.g. the path after ">" or "2>>"). Heredoc delimiters (<<) are
// never paths. On >& only fd dup/close/move targets (digits, "-",
// digits+"-") are fd references, not paths. Input redirects (<) keep the
// numeric/& filtering; output redirects (>, >>, >|, &>, &>>) accept any
// literal file name, even one that looks like a number or starts with "&".
func redirectTargets(seg []string) []string {
	var out []string
	for i := range seg {
		if !isRedirectOp(seg[i]) || i+1 >= len(seg) {
			continue
		}
		if p, ok := redirectTargetPath(seg[i], seg[i+1]); ok {
			out = append(out, p)
		}
	}
	return out
}

// redirectTargetPath returns the path a redirection operator writes to.
// Heredoc delimiters (<<) are never filesystem paths. On >& the targets
// that are fd references, not paths: fd duplication (2>&1, >&2), fd close
// (>&-, 2>&-), and Bash fd moves (2>&1-, >&2-). Input redirects (<) keep
// the numeric/& filtering. Output redirects (>, >>, >|, &>, &>>) accept any
// literal file name, even one that looks like a number (echo hi > 123
// writes a file named "123") or starts with "&" (echo hi > "&foo" writes a
// file named "&foo").
func redirectTargetPath(op, tgt string) (string, bool) {
	if tgt == "" {
		return "", false
	}
	suffix := strings.TrimLeft(op, "0123456789")
	switch suffix {
	case "<<":
		// Heredoc delimiter, never a filesystem path.
		return "", false
	case "<":
		// Input redirect: keep numeric/& filtering.
		if isPureDigits(tgt) || strings.HasPrefix(tgt, "&") {
			return "", false
		}
		return tgt, true
	case ">&":
		// fd duplication (2>&1, >&2), fd close (>&-, 2>&-), or Bash fd
		// move (2>&1-, >&2-).
		if tgt == "-" || isPureDigits(tgt) || (strings.HasSuffix(tgt, "-") && isPureDigits(tgt[:len(tgt)-1])) {
			return "", false
		}
		return tgt, true
	case ">", ">>", ">|", "&>", "&>>":
		// File-opening output redirects accept any literal filename.
		return tgt, true
	default:
		return "", false
	}
}

func isRedirectOp(t string) bool {
	s := strings.TrimLeft(t, "0123456789")
	switch s {
	case ">", ">>", ">|", "<", "<<", "&>", "&>>", ">&":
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

// editPatchTools are the tools whose args carry OMP edit directives or patch
// text; only these run ExtractPatchPaths.
var editPatchTools = map[string]bool{
	"edit": true, "ast_edit": true, "apply_patch": true, "patch": true,
}

// patchHeaderPrefixes are the *** patch-header prefixes that carry a path.
var patchHeaderPrefixes = []string{
	"*** Update File:", "*** Add File:", "*** Delete File:", "*** Move to:",
}

// ompPathDirectives are @@: directives whose remainder names files.
var ompPathDirectives = map[string]bool{
	"open": true, "find": true, "edit": true, "create": true, "write": true,
	"delete": true, "rm": true, "move": true, "rename": true, "mv": true,
	"copy": true, "cp": true,
}

// ompTwoTokenDirectives take a source and a destination path.
var ompTwoTokenDirectives = map[string]bool{
	"move": true, "rename": true, "mv": true, "copy": true, "cp": true,
}

// ompNonPathDirectives carry no file path.
var ompNonPathDirectives = map[string]bool{
	"after": true, "before": true, "rep": true, "replace": true, "end": true,
	"close": true, "context": true, "insert": true, "append": true,
	"prepend": true, "line": true, "lines": true,
}

// ExtractPatchPaths pulls file paths out of OMP @@ edit directives, bare
// @@path forms, and standard patch / unified-diff headers. Paths are
// deduplicated, preserving first-seen order.
func ExtractPatchPaths(input string) []string {
	var out []string
	seen := map[string]bool{}
	emit := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	// Hunk state: a unified-diff hunk body (counted) or a Codex *** body
	// (uncounted) must not have its +/- lines mistaken for patch headers.
	// inOMPBody marks an OMP edit body after a @@ directive or bare @@path
	// form: its lines are literal replacement/context text, never headers.
	inHunk, haveCounts, inCodexBody, inOMPBody := false, false, false, false
	oldLeft, newLeft := 0, 0
	for _, line := range strings.Split(input, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "@@:") {
			inHunk, haveCounts, inCodexBody = false, false, false
			inOMPBody = true
			body := strings.TrimSpace(strings.TrimPrefix(line, "@@:"))
			if body == "" {
				continue
			}
			head := strings.Fields(body)[0]
			rest := strings.TrimSpace(body[len(head):])
			if ompPathDirectives[head] {
				if rest == "" {
					continue
				}
				limit := 1
				if ompTwoTokenDirectives[head] {
					limit = 2
				}
				toks := splitQuoted(rest)
				for i, tok := range toks {
					if i >= limit {
						break
					}
					emit(unquote(tok))
				}
				continue
			}
			if ompNonPathDirectives[head] {
				continue
			}
			emit(head)
			continue
		}
		if _, _, isUnified := parseUnifiedHunk(line); !isUnified && line != "@@" &&
			!strings.HasPrefix(line, "@@ ") && strings.HasPrefix(line, "@@") {
			// Bare OMP @@path form.
			inHunk, haveCounts, inCodexBody = false, false, false
			inOMPBody = true
			cand := strings.TrimSpace(strings.TrimPrefix(line, "@@"))
			if cand == "" || strings.HasPrefix(cand, "-") || strings.HasPrefix(cand, "+") {
				continue
			}
			if toks := strings.Fields(cand); len(toks) > 0 {
				emit(toks[0])
			}
			continue
		}
		// Inside an OMP body, literal diff/Codex markers are replacement
		// text: they never clear the body and never emit paths.
		if inOMPBody {
			continue
		}
		if oldCnt, newCnt, ok := parseUnifiedHunk(line); ok {
			inHunk, haveCounts, inCodexBody = true, true, false
			oldLeft, newLeft = oldCnt, newCnt
			continue
		}
		if line == "@@" || strings.HasPrefix(line, "@@ ") {
			inHunk, haveCounts = true, false
			continue
		}
		if strings.HasPrefix(line, "diff --git ") {
			inHunk, haveCounts, inCodexBody = false, false, false
			emitDiffGitHeader(line, emit)
			continue
		}
		if line == "*** Begin Patch" || line == "*** End Patch" || line == "*** End of File" ||
			strings.HasPrefix(line, "Index: ") {
			inHunk, haveCounts, inCodexBody = false, false, false
			continue
		}
		if !inHunk && !inCodexBody {
			matched := false
			for _, pre := range []string{"rename from ", "rename to ", "copy from ", "copy to "} {
				if strings.HasPrefix(line, pre) {
					matched = true
					if rest := strings.TrimSpace(strings.TrimPrefix(line, pre)); rest != "" {
						emit(unquote(rest))
					}
					break
				}
			}
			if matched {
				continue
			}
		}
		if pre, ok := codexHeaderPrefix(line); ok {
			inHunk, haveCounts = false, false
			inCodexBody = pre == "*** Update File:" || pre == "*** Add File:" || pre == "*** Move to:"
			emit(unquote(strings.TrimSpace(strings.TrimPrefix(line, pre))))
			continue
		}
		if inHunk {
			if haveCounts {
				consumed := true
				switch {
				case strings.HasPrefix(line, " "):
					oldLeft--
					newLeft--
				case strings.HasPrefix(line, "-"):
					oldLeft--
				case strings.HasPrefix(line, "+"):
					newLeft--
				case strings.HasPrefix(line, "\\"):
					// "\ No newline at end of file": counts unchanged.
				default:
					// Non-hunk line: close the hunk and fall through to
					// the header extractor.
					inHunk, haveCounts = false, false
					consumed = false
				}
				if consumed {
					if inHunk && oldLeft <= 0 && newLeft <= 0 {
						inHunk, haveCounts = false, false
					}
					continue
				}
			} else if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "+") ||
				strings.HasPrefix(line, "-") || strings.HasPrefix(line, "\\") {
				continue
			} else {
				inHunk, inCodexBody = false, false
			}
		} else if inCodexBody {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "+") ||
				strings.HasPrefix(line, "-") || strings.HasPrefix(line, "\\") {
				continue
			}
			inCodexBody = false
		}
		emitPlusMinusHeader(line, emit)
	}
	return out
}

// parseUnifiedHunk parses a standard unified hunk header
// "@@ -oldStart[,oldCount] +newStart[,newCount] @@..." and returns the two
// line counts, defaulting an omitted ",count" to 1.
func parseUnifiedHunk(line string) (oldCnt, newCnt int, ok bool) {
	rest, found := strings.CutPrefix(line, "@@")
	if !found {
		return 0, 0, false
	}
	rest = strings.TrimPrefix(rest, " ")
	oldPart, rest2, ok := strings.Cut(rest, " ")
	if !ok {
		return 0, 0, false
	}
	newPart, _, _ := strings.Cut(rest2, " ")
	_, oCnt, ok1 := parseHunkRange(oldPart)
	_, nCnt, ok2 := parseHunkRange(newPart)
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return oCnt, nCnt, true
}

// parseHunkRange parses one "-N[,M]" or "+N[,M]" hunk range component.
func parseHunkRange(part string) (start, count int, ok bool) {
	if !strings.HasPrefix(part, "-") && !strings.HasPrefix(part, "+") {
		return 0, 0, false
	}
	num, cntStr, hasComma := strings.Cut(part[1:], ",")
	n, err := strconv.Atoi(num)
	if err != nil {
		return 0, 0, false
	}
	c := 1
	if hasComma {
		if c, err = strconv.Atoi(cntStr); err != nil {
			return 0, 0, false
		}
	}
	return n, c, true
}

// codexHeaderPrefix returns the *** patch-header prefix of line, if any.
func codexHeaderPrefix(line string) (string, bool) {
	for _, pre := range patchHeaderPrefixes {
		if strings.HasPrefix(line, pre) {
			return pre, true
		}
	}
	return "", false
}

// emitPlusMinusHeader extracts the path from a +++/--- patch header line.
func emitPlusMinusHeader(line string, emit func(string)) {
	var rest, stripPrefix string
	switch {
	case strings.HasPrefix(line, "+++ "):
		rest, stripPrefix = line[4:], "b/"
	case strings.HasPrefix(line, "--- "):
		rest, stripPrefix = line[4:], "a/"
	default:
		return
	}
	rest = strings.SplitN(rest, "\t", 2)[0]
	rest = strings.TrimSpace(rest)
	if rest == "" || rest == "/dev/null" {
		return
	}
	emit(strings.TrimPrefix(rest, stripPrefix))
}

// emitDiffGitHeader extracts the old and new paths from a "diff --git a/x b/y"
// header line and emits them, in order.
func emitDiffGitHeader(line string, emit func(string)) {
	toks := splitQuoted(strings.TrimPrefix(line, "diff --git "))
	if len(toks) < 2 {
		return
	}
	emit(strings.TrimPrefix(unquote(toks[0]), "a/"))
	emit(strings.TrimPrefix(unquote(toks[1]), "b/"))
}

// splitQuoted splits s on whitespace, keeping quoted runs intact.
func splitQuoted(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case inSingle:
			cur.WriteRune(r)
			if r == '\'' {
				inSingle = false
			}
		case inDouble:
			cur.WriteRune(r)
			if r == '"' {
				inDouble = false
			}
		case r == '\'':
			inSingle = true
			cur.WriteRune(r)
		case r == '"':
			inDouble = true
			cur.WriteRune(r)
		case r == ' ' || r == '\t':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

// unquote strips one matching layer of surrounding single or double quotes.
func unquote(t string) string {
	if len(t) >= 2 && ((t[0] == '\'' && t[len(t)-1] == '\'') || (t[0] == '"' && t[len(t)-1] == '"')) {
		return t[1 : len(t)-1]
	}
	return t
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
	if editPatchTools[req.ToolName] {
		for _, k := range []string{"input", "patch", "diff"} {
			v, ok := req.Args[k]
			if !ok {
				continue
			}
			for _, s := range argStrings(v) {
				raw = append(raw, ExtractPatchPaths(s)...)
			}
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

	// Restrictive-before-allow: evaluate learned rules in severity passes so
	// a restrictive rule is never shadowed by an earlier allow baseline.
	// Within a pass, slice order is preserved; the first match wins even in
	// audit mode.
	for _, action := range []string{"deny", "force_ask", "ask", "allow"} {
		for _, rule := range p.LearnedRules {
			if rule.Action != action {
				continue
			}
			if d, ok := evalLearned(rule, p, req, home, cmdCwd, resolved, segs); ok {
				return d
			}
		}
	}
	for _, rule := range p.LearnedRules {
		switch rule.Action {
		case "deny", "force_ask", "ask", "allow":
			continue
		}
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
	if rule.Category == "workspace-boundary" {
		return evalWorkspaceBoundary(rule, p, req, home, cwd)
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
		for _, pat := range rule.CommandPatterns {
			if matchCommandPattern(s, pat) {
				matched = append(matched, truncateTarget(Redact(strings.Join(s.clean, " ")), 120))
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

// valueFlags lists, per command head, the flags that consume the next
// separate token as their argument, so positional matching skips over them.
var valueFlags = map[string]map[string]bool{
	"systemctl": {"-H": true, "--host": true, "-M": true, "--machine": true, "-p": true, "--property": true, "-t": true, "--type": true, "-s": true, "--signal": true, "-n": true, "--lines": true, "-o": true, "--output": true, "--root": true},
	"docker":    {"-H": true, "--host": true, "--context": true, "--config": true, "-l": true, "--log-level": true, "-f": true, "--file": true, "-p": true, "--project-name": true, "--project-directory": true, "--env-file": true},
	"apt":       {"-o": true, "-t": true, "--target-release": true, "-c": true},
	"apt-get":   {"-o": true, "-t": true, "--target-release": true, "-c": true},
	"pip":       {"--python": true, "-p": true, "--directory": true, "--project": true, "-C": true},
	"pip3":      {"--python": true, "-p": true, "--directory": true, "--project": true, "-C": true},
	"uv":        {"--python": true, "-p": true, "--directory": true, "--project": true, "-C": true, "--config-file": true},
}

// positionalArgs returns the non-flag arguments of a command tail, skipping
// flags that consume a separate value for this head. Everything after "--"
// is positional.
func positionalArgs(head string, rest []string) []string {
	var pos []string
	flags := valueFlags[head]
	for i := 0; i < len(rest); i++ {
		tok := rest[i]
		if tok == "--" {
			pos = append(pos, rest[i+1:]...)
			break
		}
		if strings.HasPrefix(tok, "-") {
			if !strings.Contains(tok, "=") && flags[tok] {
				i++
			}
			continue
		}
		pos = append(pos, tok)
	}
	return pos
}

// matchCommandPattern reports whether segment s matches pattern pat: an
// exact command head, then the pattern's remaining tokens as positional
// arguments, skipping value-taking flags.
func matchCommandPattern(s seg, pat string) bool {
	toks := strings.Fields(pat)
	if len(toks) == 0 || s.head == "" {
		return false
	}
	if s.head != toks[0] {
		return false
	}
	if len(toks) == 1 {
		return true
	}
	pos := positionalArgs(s.head, s.clean[1:])
	if len(pos) < len(toks)-1 {
		return false
	}
	for i := range len(toks) - 1 {
		if pos[i] != toks[i+1] {
			return false
		}
	}
	return true
}

// truncateTarget normalises a command line to one line and truncates it to
// max runes, marking the cut with "...".
func truncateTarget(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > max {
		return string(r[:max]) + "..."
	}
	return s
}

// writeFileTools are the tools whose args name files they write.
var writeFileTools = map[string]bool{
	"write": true, "edit": true, "ast_edit": true, "apply_patch": true,
	"patch": true, "write_file": true, "edit_file": true, "create_file": true,
	"replace_file_content": true, "multi_replace_file_content": true,
}

// writePathArgKeys are the tool-arg keys whose values are written files.
// Cwd/cwd are deliberately absent: they name where a command runs, not a
// file it writes.
var writePathArgKeys = []string{
	"Path", "TargetFile", "DirectoryPath", "ScriptPath", "AbsolutePath",
	"path", "file_path", "dir", "paths",
}

// evalWorkspaceBoundary fires when a write request targets paths outside
// every known workspace root. It needs at least one workspace-scope allow
// baseline to have anything to compare against.
func evalWorkspaceBoundary(rule Rule, p Policy, req CheckRequest, home, cwd string) (CheckDecision, bool) {
	if len(rule.Tools) > 0 && !containsString(rule.Tools, req.ToolName) {
		return CheckDecision{}, false
	}
	var roots []string
	for _, r := range p.LearnedRules {
		if r.Category != "workspace-scope" || r.Action != "allow" {
			continue
		}
		for _, pre := range r.PathPrefixes {
			if root := RealpathDeep(pre, "", home); root != "" {
				roots = append(roots, root)
			}
		}
	}
	if len(roots) == 0 {
		return CheckDecision{}, false
	}
	if scratch := RealpathDeep("~/scratch", "", home); scratch != "" {
		roots = append(roots, scratch)
	}
	for _, pre := range rule.PathPrefixes {
		if root := RealpathDeep(pre, "", home); root != "" {
			roots = append(roots, root)
		}
	}

	writePaths := collectWritePaths(req, cwd, home)
	if len(writePaths) == 0 {
		return CheckDecision{}, false
	}
	var outside []string
	for _, wp := range writePaths {
		inside := false
		for _, root := range roots {
			if IsUnder(wp, root) {
				inside = true
				break
			}
		}
		if !inside {
			outside = append(outside, wp)
		}
	}
	if len(outside) == 0 {
		return CheckDecision{}, false
	}

	reason := "write outside known workspaces: " + strings.Join(outside, ", ")
	if p.Mode == "audit" || rule.Mode == "audit" {
		return CheckDecision{
			Decision:          rule.Action,
			EffectiveDecision: "allow",
			RuleID:            rule.ID,
			Category:          rule.Category,
			Reason:            reason,
			MatchedTargets:    outside,
			AuditOnly:         true,
		}, true
	}
	eff := rule.Action
	if (rule.Action == "ask" || rule.Action == "force_ask") && !req.Interactive {
		eff = "deny"
	}
	return CheckDecision{
		Decision:          rule.Action,
		EffectiveDecision: eff,
		RuleID:            rule.ID,
		Category:          rule.Category,
		Reason:            reason,
		MatchedTargets:    outside,
	}, true
}

// collectWritePaths returns the resolved paths a request writes: file-tool
// path args plus patch-extracted paths, or bash output-redirect targets.
func collectWritePaths(req CheckRequest, cwd, home string) []string {
	var raw []string
	if writeFileTools[req.ToolName] {
		for _, k := range writePathArgKeys {
			v, ok := req.Args[k]
			if !ok {
				continue
			}
			raw = append(raw, argStrings(v)...)
		}
		if editPatchTools[req.ToolName] {
			for _, k := range []string{"input", "patch", "diff"} {
				v, ok := req.Args[k]
				if !ok {
					continue
				}
				for _, s := range argStrings(v) {
					raw = append(raw, ExtractPatchPaths(s)...)
				}
			}
		}
		return resolveWritePaths(raw, cwd, home, false)
	}
	if req.ToolName == "bash" || req.ToolName == "run_command" {
		for _, k := range cmdArgKeys {
			v, ok := req.Args[k]
			if !ok {
				continue
			}
			for _, s := range argStrings(v) {
				collectBashWritePaths(s, &raw)
			}
		}
		return resolveWritePaths(raw, cwd, home, true)
	}
	return nil
}

// resolveWritePaths resolves, deduplicates, and (for bash) drops /dev targets.
func resolveWritePaths(raw []string, cwd, home string, skipDev bool) []string {
	var out []string
	seen := map[string]bool{}
	for _, rp := range raw {
		res := RealpathDeep(rp, cwd, home)
		if res == "" || seen[res] {
			continue
		}
		if skipDev && IsUnder(res, "/dev") {
			continue
		}
		seen[res] = true
		out = append(out, res)
	}
	return out
}

// collectBashWritePaths walks one command line's segments, collecting output
// redirect targets and recursing into shell -c wrappers.
func collectBashWritePaths(cmd string, raw *[]string) {
	for _, seg := range splitShellSegments(cmd) {
		*raw = append(*raw, outputRedirectTargets(seg)...)
		if script, ok := shellWrapperScript(stripWrappers(seg)); ok {
			collectBashWritePaths(script, raw)
		}
	}
}

// outputRedirectTargets returns the tokens following an output redirection
// operator (>, >>, >|, &>, &>>, >& — with an optional fd prefix). Input
// redirects and fd dups are not writes.
func outputRedirectTargets(seg []string) []string {
	var out []string
	for i := range seg {
		if !isRedirectOp(seg[i]) || i+1 >= len(seg) {
			continue
		}
		switch strings.TrimLeft(seg[i], "0123456789") {
		case ">", ">>", ">|", "&>", "&>>", ">&":
		default:
			continue
		}
		if p, ok := redirectTargetPath(seg[i], seg[i+1]); ok {
			out = append(out, p)
		}
	}
	return out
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
