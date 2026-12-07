package intercept

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func bashInput(cmd string) []byte {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return b
}

func matchSingleArgvRule(action, pattern, toolName string, input []byte) (Decision, bool) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID:          1,
		Name:        action + " " + pattern,
		Enabled:     true,
		Priority:    100,
		MatchTarget: "tool_input",
		MatchType:   "argv",
		Pattern:     pattern,
		Action:      action,
	}})
	return ic.Match(toolName, input)
}

func TestArgvDenyAndAskCompoundAndWrapped(t *testing.T) {
	nmapShouldMatch := []struct {
		name string
		cmd  string
	}{
		{"plain", "nmap -p 80 x"},
		{"command wrapper", "command nmap -p 80 x"},
		{"command double dash", "command -- nmap -p 80 x"},
		{"command -p", "command -p nmap -p 80 x"},
		{"path qualified", "/usr/bin/nmap -p 80 x"},
		{"sudo", "sudo nmap -p 80 x"},
		{"sudo with flags and assign", "sudo -u root -n FOO=1 nmap -p 80 x"},
		{"doas", "doas -u root nmap -p 80 x"},
		{"env with assign", "env FOO=1 nmap -p 80 x"},
		// env takes any word containing "=" as an assignment, not only NAME=.
		{"env assign with dash name", "env A-B=1 nmap -p 80 x"},
		{"env assign with dot name", "env A.B=1 nmap -p 80 x"},
		{"env assign with digit name", "env 1=2 nmap -p 80 x"},
		{"env assign with empty name", "env =x nmap -p 80 x"},
		{"env quoted odd assign", "env 'A B=1' nmap -p 80 x"},
		{"env odd assign with expansion", "env A-B=$(id) nmap -p 80 x"},
		{"sudo assign with dash name", "sudo A-B=1 nmap -p 80 x"},
		// Quoted or partly expanded assignments are still assignments to env and sudo.
		{"env double-quoted assign with expansion", `env "FOO=$HOME" nmap -p 80 x`},
		{"env assign with quoted equals", `env A"=$X" nmap -p 80 x`},
		{"env quoted name then expansion", `env 'A'=$(id) nmap -p 80 x`},
		{"env expansion before equals", `env A$(echo)=1 nmap -p 80 x`},
		{"env ANSI-C quoted assign with escaped equals", `env $'FOO\x3d1' nmap -p 80 x`},
		{"sudo double-quoted assign with expansion", `sudo "FOO=$HOME" nmap -p 80 x`},
		// sudo runs a word starting with / or = as the command, even with "=" in it.
		{"sudo command path containing equals", "sudo /tmp/a=b/nmap -p 80 x"},
		{"sudo command starting with equals", "sudo =x/nmap -p 80 x"},
		// A leading expansion may start the word with "/", and sudo runs /...=/nmap.
		{"sudo assignment-like word that may start with a slash", `sudo "$D=/nmap" -p 80 x`},
		// sudo resumes option parsing after a VAR=value word.
		{"sudo assign then option with value", "sudo FOO=1 -u root nmap -p 80 x"},
		{"sudo assign then --", "sudo FOO=1 -- nmap -p 80 x"},
		{"sudo option assign option", "sudo -u root FOO=1 -E nmap -p 80 x"},
		{"env with flags", "env -i -u HOME -C /tmp -S arg FOO=1 nmap -p 80 x"},
		{"env with expansion in assign", "env FOO=$(id) nmap -p 80 x"},
		{"env -S separate", "env -S 'nmap -p 80 x'"},
		{"env -S attached", "env -S'nmap -p 80 x'"},
		{"env --split-string equals", "env --split-string='nmap -p 80 x'"},
		{"env --split-string separate", "env --split-string 'nmap -p 80 x'"},
		{"env -S with env flags", "env -S '-i FOO=1 nmap -p 80 x'"},
		{"timeout", "timeout 30 nmap -p 80 x"},
		{"timeout with flags", "timeout -k 5 -s KILL 30 nmap -p 80 x"},
		{"nohup", "nohup nmap -p 80 x"},
		{"setsid", "setsid -f nmap -p 80 x"},
		{"stdbuf", "stdbuf -oL -eL nmap -p 80 x"},
		{"nice -n", "nice -n 10 nmap -p 80 x"},
		{"nice numeric flag", "nice -10 nmap -p 80 x"},
		{"ionice", "ionice -c 3 nmap -p 80 x"},
		{"taskset", "taskset -c 0-1 nmap -p 80 x"},
		{"chrt", "chrt -f 50 nmap -p 80 x"},
		{"watch", "watch -n 5 nmap -p 80 x"},
		{"watch -d permanent", "watch -d permanent nmap -p 80 x"},
		{"flock", "flock -n /tmp/lock nmap -p 80 x"},
		{"flock -c after lockfile", "flock /tmp/lock -c 'nmap -p 80 x'"},
		{"flock -c before lockfile", "flock -n -c 'nmap -p 80 x' /tmp/lock"},
		{"strace", "strace -f -o /tmp/trace nmap -p 80 x"},
		{"ltrace", "ltrace -f -o /tmp/ltrace nmap -p 80 x"},
		{"xargs", "echo 10.0.0.1 | xargs -n 1 nmap -p 80"},
		{"xargs -I", "xargs -I{} nmap -p 80 {}"},
		{"xargs -l bare", "xargs -l nmap"},
		{"xargs -l5 attached", "xargs -l5 nmap"},
		{"xargs -l 5 separate", "xargs -l 5 nmap"},
		{"find -exec", `find . -maxdepth 0 -exec nmap -p 80 x \;`},
		{"find -execdir", `find . -execdir nmap -p 80 x \;`},
		{"find -ok", `find . -ok nmap -p 80 x \;`},
		{"find -okdir plus", `find . -okdir nmap -p 80 x +`},
		{"find multiple -exec clauses", `find . -exec echo {} \; -exec nmap -p 80 {} \;`},
		{"find -exec shell wrapper", `find . -exec sh -ec 'nmap -p 80 x' \;`},
		{"parallel bare", "parallel nmap"},
		{"parallel with jobs and :::", "parallel -j 4 nmap -p 80 {} ::: 10.0.0.1"},
		{"parallel quoted shell string", "parallel -j 4 'nmap -p 80 {}' ::: 10.0.0.1"},
		{"parallel no command ::: bare", "parallel ::: nmap"},
		{"parallel no command ::: quoted line", `parallel ::: "nmap -p 80 x"`},
		{"parallel no command -j2 ::: bare", "parallel -j2 ::: nmap"},
		{"parallel no command ::: multiple lines", "parallel ::: echo nmap"},
		{"parallel --link ::: nmap", "parallel --link ::: nmap"},
		{"parallel --xargs ::: nmap", "parallel --xargs ::: nmap"},
		{"parallel unknown no-arg long opt", "parallel --future-flag ::: nmap"},
		{"parallel unknown value long opt", "parallel --future-val 42 nmap -p 80 x"},
		{"sudo unknown flag over-approximated", "sudo --unknown-flag nmap -p 80 x"},
		{"env unknown flag over-approximated", "env -Z nmap -p 80 x"},
		{"busybox", "busybox nmap -p 80 x"},
		{"busybox sh -c", "busybox sh -c 'nmap -p 80 x'"},
		{"chroot", "chroot / nmap -p 80 x"},
		{"chroot with userspec", "chroot --userspec=0:0 /mnt nmap -p 80 x"},
		{"exec", "exec -- nmap -p 80 x"},
		{"exec -a", "exec -a fake nmap -p 80 x"},
		{"semicolon list", "nmap -p 80 x; true"},
		{"and list", "true && nmap -p 80 x"},
		{"or list", "false || nmap -p 80 x"},
		{"pipeline", "nmap -p 80 x | tee out"},
		{"subshell", "(nmap -p 80 x)"},
		{"redirect", "nmap -p 80 x > out"},
		{"background", "nmap -p 80 x &"},
		{"prefix assign", "FOO=1 nmap -p 80 x"},
		{"expansion in later arg", "nmap $(id)"},
		{"param expansion in later arg", "nmap $TARGET"},
		{"command subst inside echo", "echo $(nmap -p 80 x)"},
		{"bash -c single quoted", "bash -c 'nmap -p 80 x'"},
		{"bash -x -c", "bash -x -c 'nmap -p 80 x'"},
		{"bash -lc", "bash -lc 'nmap -p 80 x'"},
		{"bash -ec", "bash -ec 'nmap -p 80 x'"},
		{"bash -o pipefail -c", "bash -o pipefail -c 'nmap -p 80 x'"},
		{"bash +o pipefail -c", "bash +o pipefail -c 'nmap -p 80 x'"},
		{"bash -O extglob -c", "bash -O extglob -c 'nmap -p 80 x'"},
		// Shell option syntax differs per shell; any word after an option word
		// containing c or C may be the command string.
		{"bash -oc value from next word", "bash -oc pipefail 'nmap -p 80 x'"},
		{"bash -Oc value from next word", "bash -Oc extglob 'nmap -p 80 x'"},
		{"sh -oec value from next word", "sh -oec pipefail 'nmap -p 80 x'"},
		{"bash many -o push the payload far", "bash -ooooooooooc a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 'nmap -p 80 x'"},
		{"zsh -O takes no value", "zsh -Oc 'nmap -p 80 x' 'echo hi'"},
		{"ksh -o in cluster takes no value", "ksh -oc 'nmap -p 80 x' 'echo hi'"},
		{"zsh attached -o value", "zsh -opipefail -c 'nmap -p 80 x'"},
		{"bash lone plus before -c", "bash + -c 'nmap -p 80 x'"},
		{"bash lone plus after -c", "bash -c + 'nmap -p 80 x'"},
		{"zsh lone plus then dash-led payload", "zsh -c + '-x; nmap -p 80 x'"},
		{"ksh lone plus then dash-led payload", "ksh -c + '-x; nmap -p 80 x'"},
		{"shell +c", "bash +c 'nmap -p 80 x'"},
		{"bash +oc value from next word", "bash +oc pipefail 'nmap -p 80 x'"},
		{"bash -o pipefail +c", "bash -o pipefail +c 'nmap -p 80 x'"},
		{"bash 3.2 -I", "bash -I -c 'nmap -p 80 x'"},
		{"zsh -F", "zsh -F -c 'nmap -p 80 x'"},
		{"ksh -G", "ksh -G -c 'nmap -p 80 x'"},
		{"bash --debug", "bash --debug -c 'nmap -p 80 x'"},
		{"zsh --errexit", "zsh --errexit -c 'nmap -p 80 x'"},
		{"zsh +-errexit", "zsh +-errexit -c 'nmap -p 80 x'"},
		{"bash single-dash long option -rcfile", "bash -rcfile /dev/null -c 'nmap -p 80 x'"},
		{"bash single-dash long option -init-file", "bash -init-file /dev/null -c 'nmap -p 80 x'"},
		{"zsh -c- ends options", "zsh -c- 'nmap -p 80 x'"},
		{"zsh -c +- ends options", "zsh -c +- 'nmap -p 80 x'"},
		{"zsh option word with trailing space", "zsh '-c ' 'nmap -p 80 x'"},
		{"zsh -cb then dash-led payload", "zsh -cb '-x; nmap -p 80 x'"},
		{"fish -C init command", "fish -C 'nmap -p 80 x'"},
		{"fish --init-command=", "fish --init-command='nmap -p 80 x'"},
		{"fish -d value before -c", "fish -d 3 -c 'nmap -p 80 x'"},
		// bash rejects it, but zsh and ksh accept --name for any option name.
		{"shell unknown long option before -c", "bash --unknown-opt -c 'nmap -p 80 x'"},
		{"bash --norc -c", "bash --norc -c 'nmap -p 80 x'"},
		{"bash --noprofile --rcfile /dev/null -c --", "bash --noprofile --rcfile /dev/null -c -- 'nmap -p 80 x'"},
		{"sh -c double quoted", `sh -c "nmap -p 80 x"`},
		{"zsh -c", "zsh -c 'nmap -p 80 x'"},
		{"dash -c", "dash -c 'nmap -p 80 x'"},
		{"ksh -c", "ksh -c 'nmap -p 80 x'"},
		{"fish -c", "fish -c 'nmap -p 80 x'"},
		{"fish --command", "fish --command='nmap -p 80 x'"},
		{"path qualified bash -c", "/bin/bash -c 'nmap -p 80 x'"},
		{"eval quoted", "eval 'nmap -p 80 x'"},
		{"eval separate args", "eval nmap -p 80 x"},
		{"eval with trailing subst", "eval nmap $(id)"},
		{"stacked wrappers", "sudo env FOO=1 timeout 30 nohup command /usr/bin/nmap -p 80 x"},
		{"nested payload depth 2", `bash -c "sh -c 'nmap -p 80 x'"`},
		{"nested payload depth 3", `bash -c "sh -c \"eval 'nmap -p 80 x'\""`},
		{"bad nested payload does not block later call", `bash -c "if then"; nmap -p 80 x`},
	}

	for _, action := range []string{"deny", "ask"} {
		for _, tc := range nmapShouldMatch {
			t.Run(action+"/match/"+tc.name, func(t *testing.T) {
				dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(tc.cmd))
				if !ok || dec.Action != action {
					t.Errorf("%s [\"nmap\"] on %q: got (%+v, %v), want match with action %q", action, tc.cmd, dec, ok, action)
				}
			})
		}
	}

	nmapShouldNotMatch := []struct {
		name string
		cmd  string
	}{
		{"argument to echo", "echo nmap"},
		{"prefix of other binary", "nmapx"},
		{"argument in pipeline", "echo x | grep nmap"},
		{"command -v lookup", "command -v nmap"},
		{"command -V lookup", "command -V nmap"},
		{"sudo -l list", "sudo -l nmap"},
		{"sudo -e edit", "sudo -e nmap"},
		{"env no command", "env FOO=1"},
		{"env quoted assignment then another command", `env "FOO=$HOME" ls`},
		{"sudo quoted assignment then another command", `sudo "FOO=$HOME" ls`},
		{"ionice pid mode", "ionice -p 1234"},
		{"taskset pid mode", "taskset -p 1234"},
		{"chrt pid mode", "chrt -p 1234"},
		{"xargs -l echo nmap does not match nmap", "xargs -l echo nmap"},
		{"shell script mode with -x", "bash -x nmap"},
		{"shell script file", "bash nmap"},
		{"shell -- before -c treats -c as script", "bash -- -c 'nmap -p 80 x'"},
		{"find -exec echo nmap", `find . -exec echo nmap \;`},
		{"parallel echo with nmap input", "parallel echo ::: nmap"},
		{"parallel no command ::: echo nmap quoted", `parallel ::: "echo nmap"`},
		{"parallel echo nmap ::: x", "parallel echo nmap ::: x"},
		{"parallel --link echo nmap ::: x", "parallel --link echo nmap ::: x"},
		{"parallel :::: file input", "parallel :::: nmap"},
		{"parallel :::+ separator", "parallel :::+ nmap"},
		{"chroot without command", "chroot /"},
		{"busybox list mode", "busybox --list"},
		{"unparsable single quote", "nmap 'unterminated"},
		{"unparsable subst", "nmap $("},
		{"empty command", ""},
	}

	for _, action := range []string{"deny", "ask"} {
		for _, tc := range nmapShouldNotMatch {
			t.Run(action+"/nomatch/"+tc.name, func(t *testing.T) {
				if dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(tc.cmd)); ok {
					t.Errorf("%s [\"nmap\"] on %q unexpectedly matched: %+v", action, tc.cmd, dec)
				}
			})
		}
	}

	// A program word, payload or option built at run time, or a payload nested
	// past the limit, may run nmap: the rule asks, and a deny rule's ask
	// times out to deny.
	nmapMayMatch := []struct {
		name string
		cmd  string
	}{
		{"shell opaque option before -c", "bash $OPT -c 'nmap -p 80 x'"},
		{"eval opaque leading arg", "eval $CMD nmap"},
		{"opaque command token", "$CMD -p 80 x"},
		{"shell --command without its payload", "fish --command"},
		// An unquoted expansion may split the word: X="nmap -p" runs nmap.
		{"env assignment that may split into the command", "env $X=1"},
		{"sudo assignment that may split into the command", "sudo $X=1"},
		{"env unknown options past the candidate cap", "env -Z a -Z b -Z c -Z d -Z e -Z f -Z g -Z h -Z i nmap"},
		{"sudo unknown options past the candidate cap", "sudo -Z a -Z b -Z c -Z d -Z e -Z f -Z g -Z h -Z i nmap"},
		{"nested payload depth 4 exceeds limit", `bash -c "sh -c \"bash -c 'eval \\\"nmap -p 80 x\\\"'\""`},
	}

	for _, action := range []string{"deny", "ask"} {
		for _, tc := range nmapMayMatch {
			t.Run(action+"/maymatch/"+tc.name, func(t *testing.T) {
				dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(tc.cmd))
				if !ok || dec.Action != "ask" || (action == "deny" && dec.TimeoutAction != "deny") {
					t.Errorf("%s [\"nmap\"] on %q: got (%+v, %v), want an ask", action, tc.cmd, dec, ok)
				}
			})
		}
	}

	// Non-Bash tool never matches argv rules.
	if dec, ok := matchSingleArgvRule("deny", `["nmap"]`, "shell_open", bashInput("nmap -p 80 x")); ok {
		t.Errorf("non-Bash tool matched deny rule: %+v", dec)
	}
}

func TestArgvDenyMultiTokenAndPathRules(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		cmd     string
		want    bool
	}{
		{"git config path qualified with flag", `["git","config"]`, "/usr/bin/git config --list", true},
		{"git config via command", `["git","config"]`, "command git config --list", true},
		{"git config via sudo", `["git","config"]`, "sudo git config user.name foo", true},
		{"git config opaque subcommand may match", `["git","config"]`, "git $SUB --list", true},
		{"git status does not match git config", `["git","config"]`, "git status", false},
		{"exact path rule matches exact path", `["/usr/bin/nmap"]`, "/usr/bin/nmap -p 80 x", true},
		{"exact path rule does not match bare name", `["/usr/bin/nmap"]`, "nmap -p 80 x", false},
		{"exact path rule does not match other path", `["/usr/bin/nmap"]`, "/opt/bin/nmap -p 80 x", false},
		{"builtin wrapper matches echo", `["echo"]`, "builtin -- echo hi", true},
		{"xargs with no command does not invent echo", `["echo"]`, "xargs -n 1", false},
		{"wrapper itself can still be denied", `["sudo"]`, "sudo nmap -p 80 x", true},
		{"shell itself can still be denied", `["bash"]`, "bash -c 'echo hi'", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, got := matchSingleArgvRule("deny", tc.pattern, "Bash", bashInput(tc.cmd))
			if got != tc.want {
				t.Errorf("deny %s on %q = %v, want %v", tc.pattern, tc.cmd, got, tc.want)
			}
		})
	}
}

func TestArgvAllowRemainsStrict(t *testing.T) {
	cases := []struct {
		cmd  string
		want bool
	}{
		{"whois -p 80 x", true},
		{"command whois x", false},
		{"whois x; true", false},
		{"bash -c 'whois x'", false},
		{"/usr/bin/whois x", false},
		{"sudo whois x", false},
		{"env FOO=1 whois x", false},
		{"whois $(id)", false},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			_, got := matchSingleArgvRule("allow", `["whois"]`, "Bash", bashInput(tc.cmd))
			if got != tc.want {
				t.Errorf("allow [\"whois\"] on %q = %v, want %v", tc.cmd, got, tc.want)
			}
		})
	}
}

// Hostile commands must not stall the interceptor: every word after a shell's
// -c is a candidate payload, and env/sudo try unknown options with and without
// a value (that branching was exponential: 38 env -Z flags took a second).
func TestArgvPathologicalCommandsStayFast(t *testing.T) {
	n := 20000
	cases := []struct {
		name, cmd string
		want      bool
	}{
		{"shell payload after many words", "bash -" + strings.Repeat("o", n) + "c" + strings.Repeat(" a", n) + " 'nmap -p 80 x'", true},
		{"env unknown options", "env" + strings.Repeat(" -Z", 2000) + " true", false},
		{"sudo unknown options", "sudo" + strings.Repeat(" -Z", 2000) + " true", false},
		{"sudo unknown options and words", strings.Repeat("sudo -Z ", 1000) + "true", true}, // past the step budget: a possible match
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			if _, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput(tc.cmd)); ok != tc.want {
				t.Errorf("match = %v, want %v", ok, tc.want)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("matching took %v", d)
			}
		})
	}
}

func TestArgvCompoundMalformedInputDoesNotPanic(t *testing.T) {
	inputs := [][]byte{
		nil,
		[]byte(``),
		[]byte(`not json`),
		[]byte(`{}`),
		bashInput(`whois 'unterminated`),
		bashInput(`whois $(`),
		bashInput(`if then fi; (( (`),
		bashInput(`bash -c "unterminated`),
		bashInput(`eval "((("`),
	}
	for _, action := range []string{"deny", "ask", "allow"} {
		for _, in := range inputs {
			if dec, ok := matchSingleArgvRule(action, `["whois"]`, "Bash", in); ok {
				t.Errorf("%s matched malformed input %q: %+v", action, string(in), dec)
			}
		}
	}
}

func TestArgvPriorityPreservedWithCompoundDeny(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "allow simple whois", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["whois"]`, Action: "allow"},
		{ID: 2, Name: "deny compound whois", Enabled: true, Priority: 50, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["whois"]`, Action: "deny"},
	})

	// Simple command hits the higher-priority allow rule.
	dec, ok := ic.Match("Bash", bashInput("whois -p 80 x"))
	if !ok || dec.Action != "allow" || dec.RuleID != 1 {
		t.Fatalf("simple whois: got (%+v, %v), want allow rule 1", dec, ok)
	}
	// Compound command fails the strict allow rule and falls through to the deny rule.
	dec, ok = ic.Match("Bash", bashInput("whois -p 80 x; true"))
	if !ok || dec.Action != "deny" || dec.RuleID != 2 {
		t.Fatalf("compound whois: got (%+v, %v), want deny rule 2", dec, ok)
	}
}

// An ANSI-C string is fixed text: $'nmap' and $'\x6emap' run nmap.
func TestArgvDenyDecodesANSICQuoting(t *testing.T) {
	for _, cmd := range []string{`$'nmap' -sV x`, `$'\x6emap' -sV x`, `$'\156map' -sV x`, `n$'\u006d'ap x`, `bash -c $'nmap x'`} {
		if _, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput(cmd)); !ok {
			t.Errorf("deny nmap missed %q", cmd)
		}
	}
	if _, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput(`$'nmapx' x`)); ok {
		t.Error(`deny nmap matched $'nmapx'`)
	}
}

func TestUnescapeANSIC(t *testing.T) {
	for in, want := range map[string]string{
		`rm`:          "rm",
		`r\x6d`:       "rm",
		`r\155`:       "rm",
		`r\u006D`:     "rm",
		`r\U0000006d`: "rm",
		`-r\x66`:      "-rf",
		`a\tb\n`:      "a\tb\n",
		`\'\"\\\?`:    `'"\?`,
		`\e\E`:        "\x1b\x1b",
		`\cA`:         "\x01",
		`\q\x`:        `\q\x`,
	} {
		if got := unescapeANSIC(in); got != want {
			t.Errorf("unescapeANSIC(%q) = %q, want %q", in, got, want)
		}
	}
}

// A text deny or ask rule on a Bash command also meets the command as the
// shell decodes it: quotes, backslashes, ANSI-C strings and line
// continuations removed, each command on its own line.
func TestTextRulesMatchShellDecodedCommand(t *testing.T) {
	const rmrf = `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f|-[a-z]*r[a-z]*\s+-+[a-z]*f)`
	cmds := []string{
		`rm -rf ./x`,
		`r\m -rf ./x`,
		`\r\m -rf ./x`,
		`r''m -rf ./x`,
		`"r"m -rf ./x`,
		`'rm' -rf ./x`,
		`/bin/r\m -rf ./x`,
		`$'rm' -rf ./x`,
		`$'r\x6d' -rf ./x`,
		`rm -r''f ./x`,
		`rm -r"f" ./x`,
		`rm $'-rf' ./x`,
		`rm -r$'f' ./x`,
		`rm -R -$'f' ./x`,
		`command r\m -rf ./x`,
		"r\\\nm -rf ./x",
		"rm -r\\\nf ./x",
		"rm -r \\\n -f ./x",
		"cd ./w\nr''m -rf ./x",
		"true\nrm -rf ./x",
		"echo $(r\\m -rf ./x)",
	}
	stringCmds := []string{`r\m -rf ./x`, `r''m -rf ./x`, `"r"m -rf ./x`, `rm -r''f ./x`, `rm -r$'f' ./x`}
	for _, action := range []string{"deny", "ask"} {
		for _, typ := range []string{"regex", "string"} {
			pattern, hits := rmrf, cmds
			if typ == "string" {
				pattern, hits = "rm -rf", stringCmds
			}
			ic := New(nil)
			ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "rm", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: typ, Pattern: pattern, Action: action}})
			for _, cmd := range hits {
				if _, ok := ic.Match("Bash", bashInput(cmd)); !ok {
					t.Errorf("%s %s rule missed %q", action, typ, cmd)
				}
			}
			for _, cmd := range []string{`rm -r ./x`, `echo r\m`, `ls -rf`} {
				if _, ok := ic.Match("Bash", bashInput(cmd)); ok {
					t.Errorf("%s %s rule matched %q", action, typ, cmd)
				}
			}
		}
	}

	// An allow rule is matched on the text as written only.
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "allow rm", Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: rmrf, Action: "allow"}})
	if _, ok := ic.Match("Bash", bashInput(`r\m -rf ./x`)); ok {
		t.Error(`allow rule matched the decoded form of r\m -rf`)
	}
	// Other tools are matched as written.
	ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "deny rm", Enabled: true, Priority: 100,
		MatchTarget: "tool_input", MatchType: "regex", Pattern: rmrf, Action: "deny"}})
	if _, ok := ic.Match("Write", []byte(`{"command":"r\\m -rf ./x"}`)); ok {
		t.Error("a non-Bash tool input was shell-decoded")
	}

	// JSON keys match case-insensitively and the last duplicate wins, just as
	// encoding/json decodes the Bash tool input struct.
	for _, typ := range []string{"regex", "string"} {
		pattern := rmrf
		if typ == "string" {
			pattern = "rm -rf"
		}
		ic.SetRulesForTest([]db.InterceptRule{{ID: 1, Name: "deny rm", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: typ, Pattern: pattern, Action: "deny"}})
		for _, raw := range []string{
			`{"COMMAND":"r\\m -rf ./x"}`,
			`{"Command":"r''m -rf ./x"}`,
			`{"command":"echo ok","Command":"r\\m -rf ./x"}`,
		} {
			if _, ok := ic.Match("Bash", []byte(raw)); !ok {
				t.Errorf("deny %s rule missed %s", typ, raw)
			}
		}
		// When the last duplicate is benign, the shadowed earlier command does not run.
		if _, ok := ic.Match("Bash", []byte(`{"command":"r\\m -rf ./x","Command":"echo ok"}`)); ok {
			t.Errorf("deny %s rule matched shadowed earlier command", typ)
		}
	}
}

// Option, quoting and payload edges of the compound deny matcher, one branch of
// each wrapper's option parser per row. A row that wants no match is a command
// that does not run the denied program (the wrapper rejects the option, only
// prints, or runs something else).
func TestArgvDenyOptionAndQuotingEdges(t *testing.T) {
	cases := []struct {
		name, pattern, cmd string
		want               bool
	}{
		// Words: quoting, escapes and line continuations still spell the program.
		{"backslash newline in a bare word", "", "nm\\\nap -p 80 x", true},
		{"backslash newline in double quotes", "", "\"nm\\\nap\" -p 80 x", true},
		{"escaped letter", "", `n\map -p 80 x`, true},
		{"quoted pieces", "", `n'm'"a"p -p 80 x`, true},
		{"glob in a later argument", "", "nmap -iL *.txt", true},
		{"ANSI-C quoting in a later argument", "", "nmap $'x'", true},
		{"locale quoting in a later argument", "", `nmap $"x"`, true},
		{"expansion inside double quotes later", "", `nmap "a$X"`, true},
		{"brace expansion in a later argument", "", "nmap {a,b}", true},
		{"empty program word", "", `"" nmap -p 80 x`, false},
		{"call shorter than the rule", `["git","config"]`, "git", false},
		// eval
		{"eval --", "", "eval -- nmap -p 80 x", true},
		{"eval alone", "", "eval", false},
		{"eval -- alone", "", "eval --", false},
		// Shell options before -c.
		{"shell --rcfile=", "", "bash --rcfile=/dev/null -c 'nmap -p 80 x'", true},
		{"shell unknown --opt=val", "", "bash --bogus=1 -c 'nmap -p 80 x'", true},
		{"shell --command separate", "", "fish --command 'nmap -p 80 x'", true},
		{"shell --rcfile at end", "", "bash --rcfile", false},
		{"shell -o at end", "", "bash -o", false},
		{"shell attached -o value", "", "zsh -oerrexit -c 'nmap -p 80 x'", true},
		{"shell unknown short option", "", "bash -Z -c 'nmap -p 80 x'", true},
		{"shell -c then -o in one cluster", "", "bash -co pipefail 'nmap -p 80 x'", true},
		// env
		{"env --", "", "env -- nmap -p 80 x", true},
		{"env -", "", "env - nmap -p 80 x", true},
		{"env --unset=", "", "env --unset=HOME nmap -p 80 x", true},
		{"env --help", "", "env --help nmap", false},
		{"env --version", "", "env --version nmap", false},
		{"env --split-string at end", "", "env --split-string", false},
		{"env --split-string assignment then command", "", "env --split-string 'FOO=1' nmap -p 80 x", true},
		{"env --ignore-environment", "", "env --ignore-environment nmap -p 80 x", true},
		{"env --block-signal", "", "env --block-signal nmap -p 80 x", true},
		{"env --chdir separate", "", "env --chdir /tmp nmap -p 80 x", true},
		{"env --chdir at end", "", "env --chdir", false},
		{"env unknown long option", "", "env --future nmap -p 80 x", true},
		{"env unknown long option with a value", "", "env --future val nmap -p 80 x", true},
		{"env -S attached assignment then command", "", "env -S'FOO=1' nmap -p 80 x", true},
		{"env -S empty then command", "", "env -S '' nmap -p 80 x", true},
		{"env -S at end", "", "env -S", false},
		{"env -u attached", "", "env -uHOME nmap -p 80 x", true},
		{"env -u at end", "", "env -u", false},
		{"env unknown short option with a value", "", "env -Z val nmap -p 80 x", true},
		{"env quoted assignment name", "", "env 'FOO'=1 nmap -p 80 x", true},
		// find
		{"find opaque start path", "", `find $DIR -exec nmap -p 80 {} \;`, true},
		// flock
		{"flock --", "", "flock -- /tmp/lock nmap -p 80 x", true},
		{"flock --command=", "", "flock --command='nmap -p 80 x' /tmp/lock", true},
		{"flock --command= other command", "", "flock --command='echo hi' /tmp/lock", false},
		{"flock --timeout=", "", "flock --timeout=5 /tmp/lock nmap -p 80 x", true},
		{"flock unknown --opt=val", "", "flock --bogus=1 /tmp/lock nmap", false},
		{"flock --command separate", "", "flock --command 'nmap -p 80 x' /tmp/lock", true},
		{"flock --command separate other command", "", "flock --command 'echo hi' /tmp/lock", false},
		{"flock --command at end", "", "flock --command", false},
		{"flock --shared", "", "flock --shared /tmp/lock nmap -p 80 x", true},
		{"flock --timeout separate", "", "flock --timeout 5 /tmp/lock nmap -p 80 x", true},
		{"flock --timeout at end", "", "flock --timeout", false},
		{"flock unknown long option", "", "flock --bogus /tmp/lock nmap", false},
		{"flock -c attached", "", "flock -c'nmap -p 80 x' /tmp/lock", true},
		{"flock -c attached other command", "", "flock -c'echo hi' /tmp/lock", false},
		{"flock -c separate other command", "", "flock -c 'echo hi' /tmp/lock", false},
		{"flock -c at end", "", "flock -c", false},
		{"flock -w attached", "", "flock -w5 /tmp/lock nmap -p 80 x", true},
		{"flock -w separate", "", "flock -w 5 /tmp/lock nmap -p 80 x", true},
		{"flock -w at end", "", "flock -w", false},
		{"flock unknown short option", "", "flock -Z /tmp/lock nmap", false},
		{"flock without a lockfile", "", "flock -n", false},
		{"flock lockfile only", "", "flock /tmp/lock", false},
		{"flock lockfile then --command=", "", "flock /tmp/lock --command='nmap -p 80 x'", true},
		{"flock lockfile then -c attached", "", "flock /tmp/lock -c'nmap -p 80 x'", true},
		{"flock lockfile then -c at end", "", "flock /tmp/lock -c", false},
		// parallel: with no command, the input sources combine into one line.
		{"parallel ::: then a second source", "", "parallel ::: echo ::: nmap", false},
		// Generic wrappers.
		{"sudo --user separate", "", "sudo --user root nmap -p 80 x", true},
		{"sudo --user at end", "", "sudo --user", false},
		{"sudo -u at end", "", "sudo -u", false},
		{"sudo unknown short option", "", "sudo -Z nmap -p 80 x", true},
		{"sudo unknown short option with a value", "", "sudo -Z val nmap -p 80 x", true},
		{"sudo assignment with expansion", "", "sudo FOO=$(id) nmap -p 80 x", true},
		{"sudo --preserve-env=", "", "sudo --preserve-env=PATH nmap -p 80 x", true},
		{"taskset --pid=", "", "taskset --pid=1234", false},
		{"xargs -e attached", "", "xargs -eEOF nmap -p 80", true},
		{"xargs -e bare", "", "xargs -e nmap -p 80", true},
		{"xargs -l opaque count", "", "xargs -l $N nmap -p 80", true},
		{"timeout without a command", "", "timeout 30", false},
		{"timeout without a duration", "", "timeout -s KILL", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pattern := tc.pattern
			if pattern == "" {
				pattern = `["nmap"]`
			}
			if _, got := matchSingleArgvRule("deny", pattern, "Bash", bashInput(tc.cmd)); got != tc.want {
				t.Errorf("deny %s on %q = %v, want %v", pattern, tc.cmd, got, tc.want)
			}
		})
	}
}
