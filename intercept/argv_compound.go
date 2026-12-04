package intercept

import (
	"bytes"
	"encoding/json"
	"path"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// argvMaxNestedPayloads bounds how deeply nested shell/eval/env -S payloads
// (for example, bash -c "bash -c ...") are re-parsed and walked.
const argvMaxNestedPayloads = 3

// argvMaxWrapperCandidates bounds how many wrapped-command candidates option
// disambiguation (for example repeated ambiguous optional-value flags like
// xargs -l) yields. It only counts candidates that reach a command; the
// walkers also visit each start index once, which is what keeps unknown
// options from branching exponentially.
const argvMaxWrapperCandidates = 8

// callWord is one argument word of a *syntax.CallExpr for deny/ask matching.
// Literal is true when the word contains no runtime expansion; Value holds the
// unquoted text. AssignLike is true when any literal piece of the word
// contains "=" (FOO=1, FOO=$(id), "FOO=$HOME", A-B=1, 1=2, =x), so the expanded
// word does too and env takes it as an assignment: env accepts any word with
// "=", not only a valid shell NAME=. sudo is narrower (see sudoAssign). An
// opaque word without a literal "=" is not skipped.
type callWord struct {
	Value      string
	Literal    bool
	AssignLike bool
}

// argvCompoundMatches reports whether any command executed within a Bash tool
// call matches the deny/ask prefix rule tokens. It parses the entire Bash line,
// walks every *syntax.CallExpr in the AST, strips known wrapper programs, and
// recurses into eval, shell -c, env -S, flock -c, and parallel command-string
// payloads up to argvMaxNestedPayloads deep.
//
// Parse errors never panic and always return false (no match).
func argvCompoundMatches(tokens []string, toolName string, input []byte) bool {
	if toolName != "Bash" || len(tokens) == 0 {
		return false
	}
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &in) != nil {
		return false
	}
	if strings.TrimSpace(in.Command) == "" {
		return false
	}
	m := &argvMatcher{rule: tokens, tried: map[argvKey]bool{}}
	return m.bashCommandMatchesArgv(in.Command, 0)
}

// bashDecodedInput returns the input of a Bash call with its command replaced
// by the commands the shell runs, joined by "; ", each word decoded as callWordOf
// decodes it (backslash escapes, line continuations, single and double quotes,
// $'...'), so a text rule written for "rm -rf" also meets r\m -rf. A word
// that holds an expansion is kept as written. ok is false for another tool, or
// when the command is empty or does not parse.
func bashDecodedInput(toolName string, input []byte) (string, bool) {
	if toolName != "Bash" {
		return "", false
	}
	var in map[string]json.RawMessage
	if json.Unmarshal(input, &in) != nil {
		return "", false
	}
	var command string
	if json.Unmarshal(in["command"], &command) != nil || strings.TrimSpace(command) == "" {
		return "", false
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return "", false
	}
	printer := syntax.NewPrinter()
	var cmds []string
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]string, len(call.Args))
		for i, w := range call.Args {
			if cw := callWordOf(w); cw.Literal {
				words[i] = cw.Value
				continue
			}
			var sb strings.Builder
			_ = printer.Print(&sb, w)
			words[i] = sb.String()
		}
		cmds = append(cmds, strings.Join(words, " "))
		return true
	})
	if len(cmds) == 0 {
		return "", false
	}
	// "; " and not a newline: JSON writes a newline as \n, and its "n" would
	// glue to the next word (no word boundary before "rm" in "\nrm"). No HTML
	// escaping, so < > & read as they do in the input as written.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(strings.Join(cmds, "; ")) != nil {
		return "", false
	}
	in["command"] = bytes.Clone(bytes.TrimSpace(buf.Bytes()))
	buf.Reset()
	if enc.Encode(in) != nil {
		return "", false
	}
	return string(bytes.TrimSpace(buf.Bytes())), true
}

// argvMatcher carries one rule through a single match and remembers which
// argument slices callMatchesArgv already tried. Nested wrappers reach the same
// slice many ways (sudo -Z sudo -Z ... or sudo and env alternating, each level
// trying its unknown options with and without a value), and trying each slice
// once keeps that from branching exponentially.
type argvMatcher struct {
	rule  []string
	tried map[argvKey]bool
}

type argvKey struct {
	first    *callWord
	n, depth int
}

func (m *argvMatcher) bashCommandMatchesArgv(command string, depth int) bool {
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return false
	}
	matched := false
	syntax.Walk(f, func(n syntax.Node) bool {
		if matched {
			return false
		}
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, w := range call.Args {
			words[i] = callWordOf(w)
		}
		if m.callMatchesArgv(words, depth) {
			matched = true
			return false
		}
		return true
	})
	return matched
}

// callMatchesArgv checks a single call's argv against rule, stripping known
// wrappers repeatedly and recursing into nested Bash payloads up to
// argvMaxNestedPayloads deep.
func (m *argvMatcher) callMatchesArgv(argv []callWord, depth int) bool {
	if len(argv) == 0 {
		return false
	}
	// A slice seen before returned false: a match would have ended the walk.
	key := argvKey{&argv[0], len(argv), depth}
	if m.tried[key] {
		return false
	}
	m.tried[key] = true
	if argvMatchesRulePrefix(m.rule, argv) {
		return true
	}
	if !argv[0].Literal || argv[0].Value == "" {
		return false
	}
	prog := path.Base(argv[0].Value)
	rest := argv[1:]

	switch {
	case prog == "eval":
		if depth >= argvMaxNestedPayloads {
			return false
		}
		payload, ok := evalPayload(rest)
		if !ok {
			return false
		}
		return m.bashCommandMatchesArgv(payload, depth+1)

	case isShellWrapper(prog):
		if depth >= argvMaxNestedPayloads {
			return false
		}
		for _, payload := range shellDashCPayloads(rest) {
			if m.bashCommandMatchesArgv(payload, depth+1) {
				return true
			}
		}
		return false

	case prog == "env":
		return m.envMatchesArgv(rest, depth)

	case prog == "find":
		return m.findExecMatches(rest, depth)

	case prog == "flock":
		return m.flockMatchesArgv(rest, depth)

	case prog == "parallel":
		return m.parallelMatchesArgv(rest, depth)
	}

	for _, next := range stripOneWrapperCandidates(prog, rest) {
		if len(next) > 0 && len(next) < len(argv) {
			if m.callMatchesArgv(next, depth) {
				return true
			}
		}
	}
	return false
}

// argvMatchesRulePrefix compares rule against the first len(rule) tokens of
// argv. For token 0, a rule token without a path separator matches the basename
// of the actual program; a rule token with a separator must match verbatim.
func argvMatchesRulePrefix(rule []string, argv []callWord) bool {
	if len(rule) == 0 || len(argv) < len(rule) {
		return false
	}
	for i, want := range rule {
		if !argv[i].Literal {
			return false
		}
		got := argv[i].Value
		if i == 0 {
			if got == "" {
				return false
			}
			if !strings.ContainsAny(want, "/\\") {
				got = path.Base(got)
			}
		}
		if got != want {
			return false
		}
	}
	return true
}

// callWordOf converts a Bash AST word into a callWord. Words containing any
// expansion (parameter, command/process substitution, arithmetic, glob, brace
// expansion, tilde, ANSI-C/locale quoting) become opaque (Literal: false)
// rather than failing the whole call.
func callWordOf(w *syntax.Word) callWord {
	if w == nil || len(w.Parts) == 0 {
		return callWord{}
	}
	var sb strings.Builder
	literal, assignLike := true, false
	piece := func(s string) {
		assignLike = assignLike || strings.Contains(s, "=")
	}
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			piece(p.Value)
			s, ok := unescapeBareLit(p.Value)
			if !ok {
				literal = false
				continue
			}
			sb.WriteString(s)
		case *syntax.SglQuoted:
			// $'...' is fixed text too, once its escapes are decoded.
			s := p.Value
			if p.Dollar {
				s = unescapeANSIC(s)
			}
			piece(s)
			sb.WriteString(s)
		case *syntax.DblQuoted:
			if p.Dollar {
				literal = false
				continue
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					literal = false
					continue
				}
				piece(lit.Value)
				sb.WriteString(unescapeDblQuotedLit(lit.Value))
			}
		default:
			literal = false
		}
	}
	if !literal {
		return callWord{Literal: false, AssignLike: assignLike}
	}
	return callWord{Value: sb.String(), Literal: true, AssignLike: assignLike}
}

func unescapeBareLit(s string) (string, bool) {
	var sb strings.Builder
	sb.Grow(len(s))
	hasOpenBrace := false
	hasCloseBrace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) {
				return "", false
			}
			i++
			if s[i] == '\n' {
				continue
			}
			sb.WriteByte(s[i])
			continue
		}
		switch c {
		case '*', '?', '[', ']', '~':
			return "", false
		case '{':
			hasOpenBrace = true
		case '}':
			hasCloseBrace = true
		}
		sb.WriteByte(c)
	}
	if hasOpenBrace && hasCloseBrace && (strings.Contains(s, ",") || strings.Contains(s, "..")) {
		return "", false
	}
	return sb.String(), true
}

func unescapeDblQuotedLit(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\n':
				i++
				continue
			case '"', '$', '`', '\\':
				i++
				sb.WriteByte(s[i])
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

// unescapeANSIC decodes the body of a $'...' string as Bash does: \a \b \e \E
// \f \n \r \t \v \\ \' \" \?, octal \nnn, \xHH, \uHHHH, \UHHHHHHHH and \cX.
// An unknown escape is kept as written, backslash included.
func unescapeANSIC(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			sb.WriteByte(s[i])
			continue
		}
		i++
		switch e := s[i]; e {
		case 'a':
			sb.WriteByte('\a')
		case 'b':
			sb.WriteByte('\b')
		case 'e', 'E':
			sb.WriteByte(0x1b)
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'v':
			sb.WriteByte('\v')
		case '\\', '\'', '"', '?':
			sb.WriteByte(e)
		case 'c':
			if i+1 < len(s) {
				i++
				sb.WriteByte(s[i] & 0x1f)
			} else {
				sb.WriteString(`\c`)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			v, _ := strconv.ParseUint(s[i:j], 8, 16)
			sb.WriteByte(byte(v))
			i = j - 1
		case 'x', 'u', 'U':
			digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
			j := i + 1
			for j < len(s) && j <= i+digits && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
				j++
			}
			if j == i+1 {
				sb.WriteByte('\\')
				sb.WriteByte(e)
				continue
			}
			v, _ := strconv.ParseUint(s[i+1:j], 16, 32)
			if e == 'x' {
				sb.WriteByte(byte(v))
			} else {
				sb.WriteRune(rune(v))
			}
			i = j - 1
		default:
			sb.WriteByte('\\')
			sb.WriteByte(e)
		}
	}
	return sb.String()
}

func isShellWrapper(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ksh", "fish":
		return true
	}
	return false
}

// shellDashCPayloads returns every string a shell given these arguments might
// run as a command. Shells disagree too much on option syntax to parse it
// exactly (bash -rcfile and -oc pipefail, zsh --errexit, -c- and -F, +c, a lone
// +, fish -C), so this over-approximates: after the first option word that
// could turn on command mode (any option word containing c or C, such as -c,
// +c, -lc, --command or fish -C/--init-command), every later literal word is a
// candidate, and so is the value of any option word of the form --name=value.
// Extra candidates can only add deny/ask matches. A literal -- or - before
// that point ends the options, so no -c can follow (script mode). Like
// every wrapper here, an opaque word before that point yields no payload.
func shellDashCPayloads(args []callWord) []string {
	var out []string
	cmdMode := false
	for _, a := range args {
		switch {
		case !a.Literal:
			if !cmdMode {
				return out
			}
		case cmdMode:
			out = append(out, a.Value)
		case a.Value == "--" || a.Value == "-":
			return out
		case strings.HasPrefix(a.Value, "-") || strings.HasPrefix(a.Value, "+"):
			if _, val, ok := strings.Cut(a.Value, "="); ok {
				out = append(out, val)
			}
			if strings.ContainsAny(a.Value, "cC") {
				cmdMode = true
			}
		}
	}
	return out
}

// evalPayload joins eval's arguments with spaces for re-parsing as Bash.
// A leading "--" is stripped. Opaque arguments are substituted with an
// unexpanded placeholder ($__opaque) so they never shift a later literal word
// into command position, while trailing opaque args still let a leading literal
// command match.
func evalPayload(args []callWord) (string, bool) {
	if len(args) > 0 && args[0].Literal && args[0].Value == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(args))
	hasLiteral := false
	for _, a := range args {
		if a.Literal {
			parts = append(parts, a.Value)
			hasLiteral = true
		} else {
			parts = append(parts, "$__opaque")
		}
	}
	if !hasLiteral {
		return "", false
	}
	return strings.Join(parts, " "), true
}

// envMatchesArgv handles env's options (including -S/--split-string, whose
// value is re-parsed as a Bash line at depth+1), NAME=VALUE assignments, and
// any trailing wrapped command. Unknown options are over-approximated (tried
// as 0-arg and, when applicable, 1-arg) up to argvMaxWrapperCandidates.
func (m *argvMatcher) envMatchesArgv(args []callWord, depth int) bool {
	spec := wrapperSpecs["env"]
	checkSplitString := func(val string) bool {
		if depth >= argvMaxNestedPayloads || strings.TrimSpace(val) == "" {
			return false
		}
		if m.bashCommandMatchesArgv(val, depth+1) {
			return true
		}
		// If the split-string payload starts with env options (e.g. -i or -u),
		// also evaluate it as an env invocation.
		if strings.HasPrefix(strings.TrimSpace(val), "-") {
			return m.bashCommandMatchesArgv("env "+val, depth+1)
		}
		return false
	}

	candidates := 0
	seenIdx := map[int]bool{}
	visited := map[int]bool{} // each start index is walked once, or unknown options branch exponentially
	var walk func(i int) bool
	walk = func(i int) bool {
		if candidates >= argvMaxWrapperCandidates || visited[i] {
			return false
		}
		visited[i] = true
		for i < len(args) {
			if !args[i].Literal {
				if args[i].AssignLike {
					break
				}
				return false
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				i++
				continue
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if flagName, val, ok := strings.Cut(name, "="); ok {
					if flagName == "split-string" && checkSplitString(val) {
						return true
					}
					// Known or unknown --flag=val skips one token.
					i++
					continue
				}
				if name == "help" || name == "version" {
					return false
				}
				if name == "split-string" {
					if i+1 >= len(args) {
						return false
					}
					if args[i+1].Literal && checkSplitString(args[i+1].Value) {
						return true
					}
					i += 2
					continue
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return false
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try 0-arg and 1-arg.
				if walk(i + 1) {
					return true
				}
				if i+1 < len(args) && walk(i+2) {
					return true
				}
				return false
			}

			flags := tok[1:]
			consumedNext := false
			unknownOpt := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case ch == 'S':
					if j+1 < len(flags) {
						if checkSplitString(flags[j+1:]) {
							return true
						}
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return false
						}
						if args[i+1].Literal && checkSplitString(args[i+1].Value) {
							return true
						}
						consumedNext = true
					}
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					if j+1 < len(flags) {
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return false
						}
						consumedNext = true
					}
				default:
					unknownOpt = true
					j = len(flags)
				}
			}
			if unknownOpt {
				if walk(i + 1) {
					return true
				}
				if i+1 < len(args) && walk(i+2) {
					return true
				}
				return false
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}

		for i < len(args) && args[i].AssignLike {
			i++
		}
		if i >= len(args) || seenIdx[i] {
			return false
		}
		seenIdx[i] = true
		candidates++
		return m.callMatchesArgv(args[i:], depth)
	}
	return walk(0)
}

// findExecMatches walks every -exec, -execdir, -ok, and -okdir clause inside a
// find invocation (terminated by literal ";" or "+") and runs callMatchesArgv
// on each wrapped command.
func (m *argvMatcher) findExecMatches(args []callWord, depth int) bool {
	for i := 0; i < len(args); i++ {
		if !args[i].Literal {
			continue
		}
		switch args[i].Value {
		case "-exec", "-execdir", "-ok", "-okdir":
			start := i + 1
			end := start
			terminated := false
			for end < len(args) {
				if args[end].Literal && (args[end].Value == ";" || args[end].Value == "+") {
					terminated = true
					break
				}
				end++
			}
			if terminated && end > start {
				if m.callMatchesArgv(args[start:end], depth) {
					return true
				}
				i = end
			}
		}
	}
	return false
}

// flockMatchesArgv handles both "flock [opts] <file> <cmd...>" and
// "flock [opts] <file> -c <cmd-string>" / "flock [opts] -c <cmd-string> <file>".
func (m *argvMatcher) flockMatchesArgv(args []callWord, depth int) bool {
	spec := wrapperSpecs["flock"]
	i := 0
	for i < len(args) {
		if !args[i].Literal {
			return false
		}
		tok := args[i].Value
		if tok == "--" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if flagName, val, ok := strings.Cut(name, "="); ok {
				if flagName == "command" {
					if depth < argvMaxNestedPayloads && m.bashCommandMatchesArgv(val, depth+1) {
						return true
					}
					i++
					continue
				}
				if spec.longArg[flagName] {
					i++
					continue
				}
				return false
			}
			if name == "command" {
				if i+1 >= len(args) {
					return false
				}
				if depth < argvMaxNestedPayloads && args[i+1].Literal && m.bashCommandMatchesArgv(args[i+1].Value, depth+1) {
					return true
				}
				i += 2
				continue
			}
			if spec.longNoArg[name] {
				i++
				continue
			}
			if spec.longArg[name] {
				if i+1 >= len(args) {
					return false
				}
				i += 2
				continue
			}
			return false
		}

		flags := tok[1:]
		consumedNext := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c':
				if j+1 < len(flags) {
					if depth < argvMaxNestedPayloads && m.bashCommandMatchesArgv(flags[j+1:], depth+1) {
						return true
					}
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					if depth < argvMaxNestedPayloads && args[i+1].Literal && m.bashCommandMatchesArgv(args[i+1].Value, depth+1) {
						return true
					}
					consumedNext = true
				}
			case strings.IndexByte(spec.shortNoArg, ch) >= 0:
				continue
			case strings.IndexByte(spec.shortArg, ch) >= 0:
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					if i+1 >= len(args) {
						return false
					}
					consumedNext = true
				}
			default:
				return false
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}

	// Skip positional <lockfile>.
	if i >= len(args) {
		return false
	}
	i++
	if i >= len(args) {
		return false
	}
	// Handle "flock <file> -c <cmd-string>" / "flock <file> --command <cmd-string>".
	if args[i].Literal {
		tok := args[i].Value
		if tok == "-c" || tok == "--command" {
			if i+1 < len(args) && args[i+1].Literal && depth < argvMaxNestedPayloads {
				return m.bashCommandMatchesArgv(args[i+1].Value, depth+1)
			}
			return false
		}
		if after, ok := strings.CutPrefix(tok, "--command="); ok {
			if depth < argvMaxNestedPayloads {
				return m.bashCommandMatchesArgv(after, depth+1)
			}
			return false
		}
		if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
			if depth < argvMaxNestedPayloads {
				return m.bashCommandMatchesArgv(tok[2:], depth+1)
			}
			return false
		}
	}
	return m.callMatchesArgv(args[i:], depth)
}

// parallelMatchesArgv strips parallel's leading options, stops before GNU
// parallel's input separators (:::, :::+, ::::, ::::+), and matches the
// wrapped command (including single-string shell commands like
// "parallel 'nmap -p 80 {}' ::: target").
//
// When no command precedes ":::", GNU parallel executes each argument after
// ":::" as a command line, so each literal argument up to the next separator
// is parsed as a Bash line at depth+1.
//
// Note: "parallel -a FILE" / "--arg-file FILE" and "parallel :::: FILE" read
// command lines from a file that the matcher does not read.
func (m *argvMatcher) parallelMatchesArgv(args []callWord, depth int) bool {
	isParallelSep := func(w callWord) bool {
		return w.Literal && (w.Value == ":::" || w.Value == ":::+" || w.Value == "::::" || w.Value == "::::+")
	}
	for _, cand := range stripOneWrapperCandidates("parallel", args) {
		end := len(cand)
		for idx, w := range cand {
			if isParallelSep(w) {
				end = idx
				break
			}
		}
		cmd := cand[:end]
		if len(cmd) == 0 {
			// No command before separator: for ":::" each following literal
			// argument (until any subsequent separator) runs as a command line.
			// For ":::+", "::::", and "::::+", do not guess.
			if end < len(cand) && cand[end].Literal && cand[end].Value == ":::" && depth < argvMaxNestedPayloads {
				for _, arg := range cand[end+1:] {
					if isParallelSep(arg) {
						break
					}
					if arg.Literal && m.bashCommandMatchesArgv(arg.Value, depth+1) {
						return true
					}
				}
			}
			continue
		}
		if m.callMatchesArgv(cmd, depth) {
			return true
		}
		if len(cmd) == 1 && cmd[0].Literal && depth < argvMaxNestedPayloads {
			if m.bashCommandMatchesArgv(cmd[0].Value, depth+1) {
				return true
			}
		}
	}
	return false
}

// wrapperSpec describes the leading-option layout for a known wrapper program.
// Explicit non-executing modes (stopShort / stopLong, plus --help / --version)
// skip unwrapping. Unknown options on a known wrapper are over-approximated
// (trying both 0-arg and 1-arg interpretations, capped by
// argvMaxWrapperCandidates) rather than returning no match.
type wrapperSpec struct {
	shortNoArg   string          // short flags that take no argument
	shortArg     string          // short flags that take one argument (attached or next token)
	shortOptAtt  string          // short flags that accept only an optional attached argument (never next token)
	shortOptAmb  string          // short flags with optional attached OR separate next-token value (try both)
	stopShort    string          // short flags indicating a non-executing mode (skip unwrapping)
	longNoArg    map[string]bool // --flag (no value)
	longArg      map[string]bool // --flag VAL or --flag=VAL
	longOptVal   map[string]bool // --flag or --flag=VAL (never consumes next token)
	stopLong     map[string]bool // --flag indicating a non-executing mode (skip unwrapping)
	allowBareMin bool            // treat bare "-" as a no-arg option
	allowNumFlag bool            // treat -<digits> as a no-arg option (nice -10)
	skipAssigns  bool            // skip VAR=value words among the options (sudo; env has its own walker)
	posBeforeCmd int             // required positional arguments before the wrapped command
}

func strSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

var wrapperSpecs = map[string]wrapperSpec{
	"env": {
		shortNoArg:   "i0v",
		shortArg:     "uCa",
		longNoArg:    strSet("ignore-environment", "null", "debug"),
		longArg:      strSet("unset", "chdir", "argv0"),
		longOptVal:   strSet("block-signal", "default-signal", "ignore-signal"),
		allowBareMin: true,
	},
	"command": {
		shortNoArg: "p",
		stopShort:  "vV",
	},
	"builtin": {},
	"exec": {
		shortNoArg: "cl",
		shortArg:   "a",
	},
	"nohup": {},
	"setsid": {
		shortNoArg: "cfw",
		longNoArg:  strSet("ctty", "fork", "wait"),
	},
	"stdbuf": {
		shortArg: "ioe",
		longArg:  strSet("input", "output", "error"),
	},
	"nice": {
		shortArg:     "n",
		longArg:      strSet("adjustment"),
		allowNumFlag: true,
	},
	"ionice": {
		shortNoArg: "t",
		shortArg:   "cn",
		stopShort:  "pPu",
		longNoArg:  strSet("ignore"),
		longArg:    strSet("class", "classdata"),
		stopLong:   strSet("pid", "pgid", "uid"),
	},
	"timeout": {
		shortNoArg:   "fpv",
		shortArg:     "ks",
		longNoArg:    strSet("foreground", "preserve-status", "verbose"),
		longArg:      strSet("kill-after", "signal"),
		posBeforeCmd: 1, // DURATION
	},
	"taskset": {
		shortNoArg:   "ca",
		stopShort:    "p",
		longNoArg:    strSet("cpu-list", "all-tasks"),
		stopLong:     strSet("pid"),
		posBeforeCmd: 1, // MASK / CPU-LIST
	},
	"chrt": {
		shortNoArg:   "abdforiRv",
		shortArg:     "TPD",
		stopShort:    "pm",
		longNoArg:    strSet("all-tasks", "batch", "deadline", "fifo", "idle", "other", "rr", "reset-on-fork", "verbose"),
		longArg:      strSet("sched-runtime", "sched-period", "sched-deadline"),
		stopLong:     strSet("pid", "max"),
		posBeforeCmd: 1, // PRIORITY
	},
	"sudo": {
		shortNoArg:  "AbBEHikKnPsSv",
		shortArg:    "CDghprRtTuU",
		stopShort:   "elV",
		longNoArg:   strSet("askpass", "background", "bell", "set-home", "login", "reset-timestamp", "remove-timestamp", "non-interactive", "preserve-groups", "shell", "stdin", "validate"),
		longArg:     strSet("close-from", "chdir", "group", "host", "prompt", "role", "chroot", "type", "command-timeout", "user", "other-user"),
		longOptVal:  strSet("preserve-env"),
		stopLong:    strSet("edit", "list"),
		skipAssigns: true,
	},
	"doas": {
		shortNoArg: "Lns",
		shortArg:   "au",
		stopShort:  "C",
	},
	"watch": {
		shortNoArg:  "bcCegprtwx",
		shortArg:    "nq",
		shortOptAmb: "d",
		longNoArg:   strSet("beep", "color", "no-color", "errexit", "chgexit", "precise", "no-rerun", "no-title", "no-wrap", "exec"),
		longArg:     strSet("interval", "equexit"),
		longOptVal:  strSet("differences"),
	},
	"flock": {
		shortNoArg:   "sxeunFo",
		shortArg:     "wE",
		longNoArg:    strSet("shared", "exclusive", "unlock", "nb", "nonblock", "no-fork", "close", "verbose"),
		longArg:      strSet("timeout", "wait", "conflict-exit-code"),
		posBeforeCmd: 1, // LOCKFILE
	},
	"strace": {
		shortNoArg: "cCdfFikqrtTvwxyYzZ",
		shortArg:   "abeEIoOpPsSuUX",
		longNoArg:  strSet("summary-only", "summary", "debug", "follow-forks", "instruction-pointer", "stack-traces", "quiet", "relative-timestamps", "absolute-timestamps", "syscall-times", "no-abbrev", "summary-wall-clock", "hex", "decode-fds", "decode-pids", "successful-only", "failed-only"),
		longArg:    strSet("columns", "detach-on", "trace", "env", "interruptible", "output", "output-separately", "attach", "trace-path", "string-limit", "summary-sort-by", "user", "signal", "status", "inject", "fault", "raw", "read", "write", "abbrev", "verbose", "silence", "strings-in-hex", "const-print-style"),
	},
	"ltrace": {
		shortNoArg: "bcCfiLrStT",
		shortArg:   "aADeFlnopsuwx",
		longNoArg:  strSet("no-signals", "demangle", "syscalls"),
		longArg:    strSet("align", "arraylen", "config", "debug", "library", "indent", "output", "attach", "strsize", "username", "where"),
	},
	"xargs": {
		shortNoArg:  "0oprtx",
		shortArg:    "adEILnPsR",
		shortOptAtt: "ei",
		shortOptAmb: "l",
		longNoArg:   strSet("null", "open-tty", "interactive", "no-run-if-empty", "verbose", "exit", "show-limits"),
		longArg:     strSet("arg-file", "delimiter", "eof", "replace", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"),
	},
	"busybox": {
		stopLong: strSet("list", "list-full", "list-modules", "install"),
	},
	"chroot": {
		longNoArg:    strSet("skip-chdir"),
		longArg:      strSet("userspec", "groups"),
		posBeforeCmd: 1, // NEWROOT
	},
	"parallel": {
		shortNoArg: "0kmquvXi",
		shortArg:   "jnNPILSadEC",
		longNoArg:  strSet("null", "keep-order", "quote", "ungroup", "verbose", "bar", "eta", "progress", "no-notice", "will-cite", "plain", "pipe", "pipepart", "line-buffer", "group", "dry-run", "shuf", "link", "xargs"),
		longArg:    strSet("jobs", "max-args", "max-procs", "max-lines", "sshlogin", "sshloginfile", "basefile", "transferfile", "total-jobs", "block", "recstart", "recend", "compress-program", "use-compress-program", "nice", "sshdelay", "arg-file", "delimiter", "colsep", "tagstring", "timeout", "delay", "retries", "results", "joblog", "workdir", "wd", "env", "halt", "memfree", "load"),
		longOptVal: strSet("tag"),
	},
}

// stripOneWrapperCandidates returns the possible wrapped-command slices after
// stripping prog's options, assignments, and required positional arguments.
// For unambiguous known options it returns one slice; for optional-argument
// flags (such as xargs -l) or unknown options on a known wrapper it tries both
// 0-arg and 1-arg interpretations up to argvMaxWrapperCandidates.
func stripOneWrapperCandidates(prog string, args []callWord) [][]callWord {
	spec, ok := wrapperSpecs[prog]
	if !ok {
		return nil
	}
	var out [][]callWord
	seenIdx := map[int]bool{}
	visited := map[int]bool{} // each start index is walked once, or unknown options branch exponentially
	var walk func(i int)
	walk = func(i int) {
		if len(out) >= argvMaxWrapperCandidates || visited[i] {
			return
		}
		visited[i] = true
		for i < len(args) {
			// sudo stores a VAR=value word and resumes option parsing after it.
			if spec.skipAssigns && sudoAssign(args[i]) {
				i++
				continue
			}
			if !args[i].Literal {
				return
			}
			tok := args[i].Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" {
				if spec.allowBareMin {
					i++
					continue
				}
				break
			}
			if !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name := tok[2:]
				if flagName, _, ok := strings.Cut(name, "="); ok {
					if spec.stopLong[flagName] {
						return
					}
					// Known or unknown --flag=val consumes one token.
					i++
					continue
				}
				if name == "help" || name == "version" || spec.stopLong[name] {
					return
				}
				if spec.longNoArg[name] || spec.longOptVal[name] {
					i++
					continue
				}
				if spec.longArg[name] {
					if i+1 >= len(args) {
						return
					}
					i += 2
					continue
				}
				// Unknown long option without "=": try both 0-arg and 1-arg.
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}

			flags := tok[1:]
			if spec.allowNumFlag && isAllDigits(flags) {
				i++
				continue
			}
			consumedNext := false
			ambiguousNext := false
			unknownNext := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				switch {
				case strings.IndexByte(spec.stopShort, ch) >= 0:
					return
				case strings.IndexByte(spec.shortNoArg, ch) >= 0:
					continue
				case strings.IndexByte(spec.shortOptAtt, ch) >= 0:
					j = len(flags)
				case strings.IndexByte(spec.shortOptAmb, ch) >= 0:
					if j+1 < len(flags) {
						// Attached value (e.g. -l5) consumes the rest of this token.
						j = len(flags)
					} else {
						// Bare flag: try treating as no-arg AND (if a next token
						// could be its optional argument) consuming the next token.
						ambiguousNext = true
					}
				case strings.IndexByte(spec.shortArg, ch) >= 0:
					if j+1 < len(flags) {
						j = len(flags)
					} else {
						if i+1 >= len(args) {
							return
						}
						consumedNext = true
					}
				default:
					// Unknown short flag on a known wrapper: try both 0-arg and 1-arg.
					unknownNext = true
					j = len(flags)
				}
			}
			if unknownNext {
				walk(i + 1)
				if i+1 < len(args) {
					walk(i + 2)
				}
				return
			}
			if ambiguousNext && !consumedNext {
				// Interpretation 1: no-arg.
				walk(i + 1)
				// Interpretation 2: consumes next token as optional value
				// (e.g. xargs -l 5 nmap, watch -d permanent nmap).
				if i+1 < len(args) && optAmbMayConsume(prog, args[i+1]) {
					walk(i + 2)
				}
				return
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}

		if spec.posBeforeCmd > 0 {
			if i+spec.posBeforeCmd > len(args) {
				return
			}
			i += spec.posBeforeCmd
		}
		if i >= len(args) || seenIdx[i] {
			return
		}
		seenIdx[i] = true
		out = append(out, args[i:])
	}
	walk(0)
	return out
}

// sudoAssign reports whether sudo takes w as a VAR=value word. sudo's is_envar
// also requires that the word not start with "/" or "=", so sudo /a=b/nmap
// runs /a=b/nmap; env, by contrast, takes any word containing "=".
func sudoAssign(w callWord) bool {
	return w.AssignLike && (!w.Literal || !strings.ContainsAny(w.Value[:1], "/="))
}

func optAmbMayConsume(prog string, next callWord) bool {
	if !next.Literal {
		return true
	}
	switch prog {
	case "xargs":
		return isAllDigits(next.Value)
	case "watch":
		return next.Value == "permanent" || next.Value == "cumulative"
	default:
		return !strings.HasPrefix(next.Value, "-")
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
