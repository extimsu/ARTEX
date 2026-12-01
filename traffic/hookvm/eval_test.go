package hookvm

import (
	"context"
	"errors"
	"go/parser"
	"reflect"
	"strings"
	"testing"
)

// exprVars is the scope every expression case runs in; rebuilt per case so a
// mutating case cannot leak into the next.
func exprVars() map[string]any {
	return map[string]any{
		"n":   int64(7),
		"f":   2.5,
		"s":   "hello",
		"ok":  true,
		"b":   []byte("AB"),
		"l":   []any{int64(1), "x"},
		"ss":  []string{"p", "q"},
		"m":   map[string]any{"k": "v"},
		"h":   map[string][]string{"X-A": {"1", "2"}},
		"big": int64(1 << 40),
		"err": errors.New("bad"),
		"req": &Request{Scheme: "https", Host: "h.test", Port: "443", Method: "GET", Path: "/p", RawQuery: "q=1",
			Headers: map[string][]string{"X-A": {"1", "2"}}, Body: []byte("body")},
		"resp": &Response{Status: 404, Headers: map[string][]string{"Ct": {"x"}}, Body: []byte("rb")},
	}
}

// evalExpr evaluates one expression the way a running hook would, returning its
// value or the error Program.run would surface for it.
func evalExpr(t *testing.T, src string) (v any, err error) {
	t.Helper()
	x, perr := parser.ParseExpr(src)
	if perr != nil {
		t.Fatalf("parse %q: %v", src, perr)
	}
	prog := &Program{imports: map[string]string{"strings": "strings"}}
	e := &vm{ctx: context.Background(), prog: prog, maxSteps: DefaultMaxSteps, memLimit: DefaultMaxMemory}
	sc := newEnv(nil)
	for k, val := range exprVars() {
		sc.define(k, val)
	}
	defer func() {
		if r := recover(); r != nil {
			if ve, ok := r.(vmErr); ok {
				err = ve.err
				return
			}
			err = &PanicError{Value: r}
		}
	}()
	return e.eval(x, sc), nil
}

// Every expression kind the evaluator supports yields the Go value a hook
// author expects: ints are int64, floats float64, non-byte slices []any.
func TestEvalExpressionValues(t *testing.T) {
	vars := exprVars()
	for _, tc := range []struct {
		src  string
		want any
	}{
		// literals and identifiers
		{"42", int64(42)},
		{"0x1f", int64(31)},
		{"1.5", 1.5},
		{`"a\tb"`, "a\tb"},
		{"`r\\n`", `r\n`},
		{"'x'", int64('x')},
		{"'é'", int64(233)},
		{"true", true},
		{"nil", nil},
		{"(n)", int64(7)},
		// unary
		{"-n", int64(-7)},
		{"-f", -2.5},
		{"+n", int64(7)},
		{"!ok", false},
		// integer arithmetic truncates toward zero like Go
		{"n / 2", int64(3)},
		{"-n / 2", int64(-3)},
		{"n % 3", int64(1)},
		{"-n % 3", int64(-1)},
		{"n*2 - 1", int64(13)},
		{"n < 8", true},
		{"n <= 7", true},
		{"n > 7", false},
		{"n >= 8", false},
		// a float on either side promotes the operation to float64
		{"f + 1", 3.5},
		{"1 + f", 3.5},
		{"f - 0.5", 2.0},
		{"f * 2", 5.0},
		{"n / 2.0", 3.5},
		{"f > 2", true},
		{"2 >= f", false},
		// strings concatenate and compare lexically
		{`s + "!"`, "hello!"},
		{`"a" < "b"`, true},
		{`s <= "hello"`, true},
		{`"b" > s`, false},
		{`s >= "a"`, true},
		// equality compares numbers across int/float, never strings to numbers
		{"n == 7.0", true},
		{"f == 2", false},
		{`s == "hello"`, true},
		{`s != "x"`, true},
		{`"1" == 1`, false},
		{"nil == nil", true},
		{"m == nil", false},
		{"ok != false", true},
		// && and || short-circuit: the undefined right side is never evaluated
		{"false && undefinedName", false},
		{"ok || undefinedName", true},
		{"ok && n > 1", true},
		// indexing
		{`m["k"]`, "v"},
		{`m["missing"]`, nil},
		{`h["X-A"]`, []string{"1", "2"}},
		{"b[1]", int64('B')},
		{"l[1]", "x"},
		{"ss[0]", "p"},
		{"s[1]", int64('e')},
		// slicing
		{"s[1:3]", "el"},
		{"s[:2]", "he"},
		{"s[3:]", "lo"},
		{"s[:]", "hello"},
		{"s[5:]", ""},
		{"b[1:]", []byte("B")},
		{"l[:1]", []any{int64(1)}},
		{"ss[1:2]", []string{"q"}},
		// composite literals and conversions
		{"[]byte{65, 'B'}", []byte("AB")},
		{`[]any{1, "a"}`, []any{int64(1), "a"}},
		{`[]string{"a"}`, []any{"a"}},
		{`map[string]any{"a": 1}`, map[string]any{"a": int64(1)}},
		{"[]byte(s)", []byte("hello")},
		{"[]byte(b)", []byte("AB")},
		{"make([]any, 2)", []any{nil, nil}},
		{"make([]byte, 2)", []byte{0, 0}},
		{"make(map[string]any)", map[string]any{}},
		// builtins
		{"len(s)", int64(5)},
		{"len(b)", int64(2)},
		{"len(l)", int64(2)},
		{"len(ss)", int64(2)},
		{"len(m)", int64(1)},
		{"len(h)", int64(1)},
		{"cap(b)", int64(2)},
		{"len(nil)", int64(0)},
		{`append(b, 67, []byte("DE"))`, []byte("ABCDE")},
		{"append(l, 2, 3)", []any{int64(1), "x", int64(2), int64(3)}},
		{`string("x")`, "x"},
		{"string(b)", "AB"},
		{"string(65)", "A"},
		{"int(f)", int64(2)},
		{"int64(n)", int64(7)},
		{"float64(n)", 7.0},
		{"byte(300)", int64(44)},
		// host object fields and methods
		{"req.Scheme", "https"},
		{"req.Host", "h.test"},
		{"req.Port", "443"},
		{"req.Method", "GET"},
		{"req.Path", "/p"},
		{"req.RawQuery", "q=1"},
		{"req.Headers", map[string][]string{"X-A": {"1", "2"}}},
		{"req.Body", []byte("body")},
		{"resp.Status", int64(404)},
		{"resp.Headers", map[string][]string{"Ct": {"x"}}},
		{"resp.Body", []byte("rb")},
		{`req.GetHeader("x-a")`, "1"},
		{`req.GetHeader("missing")`, ""},
		{`resp.GetHeader("ct")`, "x"},
		{"err.Error()", "bad"},
		{"strings.ToUpper(s)", "HELLO"},
		// type assertions
		{"s.(string)", "hello"},
		{"n.(int)", int64(7)},
		{"n.(int64)", int64(7)},
		{"f.(float64)", 2.5},
		{"ok.(bool)", true},
		{"b.([]byte)", []byte("AB")},
		{"l.([]any)", vars["l"]},
		{"m.(map[string]any)", vars["m"]},
	} {
		got, err := evalExpr(t, tc.src)
		if err != nil {
			t.Errorf("%s: unexpected error %v", tc.src, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s = %#v (%T), want %#v (%T)", tc.src, got, got, tc.want, tc.want)
		}
	}
}

// Type errors and unsupported forms fail with a message naming the problem;
// Go runtime faults (division by zero, bad index) surface as a PanicError.
func TestEvalExpressionErrors(t *testing.T) {
	for _, tc := range []struct {
		src    string
		msg    string // substring of the error
		panics bool   // a *PanicError rather than a plain error
		is     error  // sentinel the error must wrap
	}{
		{src: "!n", msg: "expected bool, got int64"},
		{src: "^n", msg: "unsupported unary op ^"},
		{src: "-s", msg: "expected int, got string"},
		{src: "n << 1", msg: "unsupported binary op <<"},
		{src: "n & 1", msg: "unsupported binary op &"},
		{src: "s + 1", msg: "expected string, got int64"},
		{src: `s - "x"`, msg: "expected int, got string"},
		{src: "ok && n", msg: "expected bool, got int64"},
		{src: "n / 0", msg: "integer divide by zero", panics: true},
		{src: "n % 0", msg: "integer divide by zero", panics: true},
		{src: "f / 0", msg: "division by zero", panics: true},
		{src: "l == l", msg: "uncomparable", panics: true},
		{src: "undefinedName", msg: `undefined identifier "undefinedName"`},
		{src: "m[1]", msg: "expected string, got int64"},
		{src: "n[0]", msg: "cannot index int64"},
		{src: "b[2]", msg: "index out of range", panics: true},
		{src: "l[-1]", msg: "index out of range", panics: true},
		{src: "s[5]", msg: "index out of range", panics: true},
		{src: "s[2:1]", msg: "slice bounds out of range", panics: true},
		{src: "s[0:6]", msg: "slice bounds out of range", panics: true},
		{src: "s[-1:]", msg: "slice bounds out of range", panics: true},
		{src: "n[0:0]", msg: "cannot slice int64"},
		{src: "m[:]", msg: "cannot slice map[string]interface {}"},
		{src: "map[string]any{1: 2}", msg: "expected string, got int64"},
		{src: "map[string]any{1}", msg: "map literal requires key:value"},
		{src: "Request{}", msg: "unsupported composite literal *ast.Ident"},
		{src: "[]byte(n)", msg: "expected []byte or string, got int64"},
		{src: "make()", msg: "make expects 1..3 args"},
		{src: "make([]any, -1)", msg: "make: negative length"},
		{src: "make(int)", msg: "unsupported make type *ast.Ident"},
		{src: "make([]any, big)", is: ErrMemoryLimit},
		{src: "make([]byte, big)", is: ErrMemoryLimit},
		{src: "make(map[string]any, big)", is: ErrMemoryLimit},
		{src: "append(b)", msg: "append expects >=2 args"},
		{src: "append(s, 1)", msg: `unsupported builtin "append"`},
		{src: "delete(m)", msg: `unsupported builtin "delete"`},
		{src: "string(f)", msg: `unsupported builtin "string"`},
		{src: "len(s, s)", msg: `unsupported builtin "len"`},
		{src: "int(s)", msg: "expected int, got string"},
		{src: "float64(s)", msg: "expected float64, got string"},
		{src: `panic("boom")`, msg: "hook panic: boom", panics: true},
		{src: "panic()", msg: "hook panic: hook panic", panics: true},
		{src: "nope(1)", msg: `undefined function "nope"`},
		{src: "(n)()", msg: "unsupported call target *ast.ParenExpr"},
		{src: "n.Foo()", msg: "unsupported method Foo on int64"},
		{src: "err.Foo()", msg: "unsupported method Foo on error"},
		{src: "req.Nope()", msg: "unsupported method Nope"},
		{src: "req.GetHeader()", msg: "unsupported method GetHeader"},
		{src: "strings.Nope(s)", msg: "unsupported stdlib call strings.Nope"},
		{src: "s.(int)", msg: "type assertion failed"},
		{src: "s.(error)", msg: "unsupported type assertion *ast.Ident"},
		{src: "s.(chan int)", msg: "unsupported type assertion *ast.ChanType"},
		{src: "req.Nope", msg: `unknown field "Nope" on *hookvm.Request`},
		{src: "resp.Path", msg: `unknown field "Path" on *hookvm.Response`},
		{src: "n.X", msg: `unknown field "X" on int64`},
		{src: "*n", msg: "unsupported expression *ast.StarExpr"},
		{src: "func() {}", msg: "unsupported expression *ast.FuncLit"},
	} {
		_, err := evalExpr(t, tc.src)
		if err == nil {
			t.Errorf("%s: no error", tc.src)
			continue
		}
		if tc.msg != "" && !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: err = %q, want it to contain %q", tc.src, err, tc.msg)
		}
		var pe *PanicError
		if errors.As(err, &pe) != tc.panics {
			t.Errorf("%s: err = %T %v, panic error = %v", tc.src, err, err, tc.panics)
		}
		if tc.is != nil && !errors.Is(err, tc.is) {
			t.Errorf("%s: err = %v, want %v", tc.src, err, tc.is)
		}
	}
}

// hookPrelude is the package clause and imports the statement cases share; Go's
// parser does not reject unused imports, so every case gets all three.
const hookPrelude = "package hook\nimport (\n\t\"errors\"\n\t\"strconv\"\n\t\"strings\"\n)\n"

// runRequestHook compiles decls plus an OnRequest whose body is body (followed by
// return nil) and runs it on req.
func runRequestHook(t *testing.T, decls, body string, req *Request, opts RunOptions) error {
	t.Helper()
	prog, err := Compile("request", hookPrelude+decls+"\nfunc OnRequest(req *Request) error {\n"+body+"\nreturn nil\n}\n")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return prog.RunRequest(context.Background(), req, opts)
}

// Statements behave like Go: loops honour break/continue (continue still runs
// the post statement), scopes shadow, var decls start at the zero value, and
// range walks bytes, runes, slices and sorted map keys. Each case writes its
// observable result to req.Path.
func TestRunStatementSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, decls, body string
		want              string
	}{
		{name: "for continue runs post", body: `sum := 0
for i := 0; i < 5; i++ {
	if i == 2 {
		continue
	}
	sum += i
}
req.Path = strconv.Itoa(sum)`, want: "8"},
		{name: "for break from nested if", body: `i := 0
for {
	if i >= 3 {
		break
	}
	i++
}
req.Path = strconv.Itoa(i)`, want: "3"},
		{name: "return from inside for", body: `for i := 0; i < 10; i++ {
	if i == 4 {
		req.Path = strconv.Itoa(i)
		return nil
	}
}
req.Path = "fell through"`, want: "4"},
		{name: "inc dec and compound assign", body: `n := 5
n--
n--
n++
n -= 3
n += 10
s := "a"
s += "b"
req.Path = s + strconv.Itoa(n)`, want: "ab11"},
		{name: "var zero values", body: `var s string
var n int
var f float64
var ok bool
var m map[string]any
var bs []byte
var xs []any
var any0 error
if s == "" && n == 0 && f == 0 && !ok && len(m) == 0 && len(bs) == 0 && len(xs) == 0 && any0 == nil {
	req.Path = "zero"
}`, want: "zero"},
		{name: "var with initialisers", body: `var a, b = 1, "x"
req.Path = strconv.Itoa(a) + b`, want: "1x"},
		{name: "append to nil slice", body: `var xs []any
xs = append(xs, "a", "b")
var bs []byte
bs = append(bs, 'c')
req.Path = strings.Join(xs, "") + string(bs)`, want: "abc"},
		{name: "else if chain", body: `n := 2
if n == 1 {
	req.Path = "one"
} else if n == 2 {
	req.Path = "two"
} else {
	req.Path = "many"
}`, want: "two"},
		{name: "if init is scoped to the if", body: `x := "outer"
if x := "inner"; x == "inner" {
	req.Path = x
}
req.Path = req.Path + "/" + x`, want: "inner/outer"},
		{name: "block shadows, plain assign reaches outer", body: `x := 1
y := 1
{
	x := 2
	_ = x
	y = 2
}
req.Path = strconv.Itoa(x) + strconv.Itoa(y)`, want: "12"},
		{name: "parallel assign swaps", body: `a, b := "x", "y"
a, b = b, a
req.Path = a + b`, want: "yx"},
		{name: "multi-value helper", decls: `func cut(s string) (string, string) {
	i := strings.Index(s, "=")
	return s[:i], s[i+1:]
}`, body: `k, v := cut("a=b")
req.Path = v + k`, want: "ba"},
		{name: "comma-ok index and assertion", body: `m := map[string]any{"k": "s"}
v, found := m["k"]
_, missing := m["z"]
str, isStr := m["k"].(string)
num, isNum := m["k"].(int)
if found && !missing && v == "s" && isStr && str == "s" && !isNum && num == 0 {
	req.Path = "ok"
}`, want: "ok"},
		{name: "comma-ok on headers", body: `vs, found := req.Headers["X-A"]
if found {
	req.Path = vs[0]
}`, want: "1"},
		{name: "range string yields byte offset and rune", body: `out := ""
for i, r := range "aé!" {
	out += strconv.Itoa(i) + ":" + strconv.Itoa(r) + ","
}
req.Path = out`, want: "0:97,1:233,3:33,"},
		{name: "range bytes, slices and split", body: `out := ""
for _, c := range []byte("hi") {
	out += strconv.Itoa(c)
}
for i, v := range []any{"x", "y"} {
	out += strconv.Itoa(i) + v
}
for _, p := range strings.Split("a,b", ",") {
	out += p
}
req.Path = out`, want: "1041050x1yab"},
		{name: "range maps in sorted key order", body: `out := ""
for k, vs := range req.Headers {
	out += k + vs[0]
}
for k, v := range map[string]any{"z": "1", "a": "2"} {
	out += k + v
}
req.Path = out`, want: "X-A1a2z1"},
		{name: "range over nil is empty", body: `m := map[string]any{}
for k := range m["missing"] {
	req.Path = "ran " + k
}
req.Path = req.Path + "|"`, want: "|"},
		{name: "range assigns existing vars", body: `k := ""
for k = range map[string]any{"only": 1} {
}
req.Path = k`, want: "only"},
		{name: "range break, continue and return", body: `n := 0
for i := range []any{0, 1, 2, 3, 4} {
	if i == 1 {
		continue
	}
	if i == 3 {
		break
	}
	n++
}
for _, v := range []any{"a", "b"} {
	if v == "b" {
		req.Path = strconv.Itoa(n) + v
		return nil
	}
}
req.Path = "fell through"`, want: "2b"},
		{name: "recursion", decls: `func fact(n int) int {
	if n <= 1 {
		return 1
	}
	return n * fact(n-1)
}`, body: `req.Path = strconv.Itoa(fact(5))`, want: "120"},
		{name: "package consts visible in helpers", decls: `const greeting = "hi"
const neg = -3
const half = -0.5
const on = true
func greet() string { return greeting }`, body: `if on && half < 0 {
	req.Path = greet() + strconv.Itoa(neg)
}`, want: "hi-3"},
		{name: "unnamed and blank params", decls: `func two(int, int) int { return 2 }
func second(_ string, b string) string { return b }`, body: `req.Path = strconv.Itoa(two(0, 0)) + second("a", "b")`, want: "2b"},
		{name: "empty and bare return in helper", decls: `func noop() {
	;
	return
}`, body: `noop()
req.Path = "ran"`, want: "ran"},
		{name: "index assignment", body: `b := []byte("abc")
b[0] = 'z'
l := []any{"a", "b"}
l[1] = "c"
m := map[string]any{}
m["k"] = "v"
delete(m, "gone")
req.Path = string(b) + l[0] + l[1] + m["k"]`, want: "zbcacv"},
		{name: "delete from map and headers", body: `m := map[string]any{"a": 1, "b": 2}
delete(m, "a")
delete(req.Headers, "X-A")
req.Path = strconv.Itoa(len(m)) + strconv.Itoa(len(req.Headers))`, want: "10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &Request{Headers: map[string][]string{"X-A": {"1"}}}
			if err := runRequestHook(t, tc.decls, tc.body, req, RunOptions{}); err != nil {
				t.Fatalf("run: %v", err)
			}
			if req.Path != tc.want {
				t.Fatalf("Path = %q, want %q", req.Path, tc.want)
			}
		})
	}
}

// Statement-level misuse fails the run with a message naming the problem.
func TestRunStatementErrors(t *testing.T) {
	for _, tc := range []struct {
		name, decls, body string
		msg               string
		is                error
	}{
		{name: "assign to undeclared", body: `x = 1`, msg: `undefined variable "x"`},
		{name: "too few values", body: `a, b := 1
_, _ = a, b`, msg: "assignment count mismatch: 2 lhs vs 1 rhs"},
		{name: "too many targets for multi-value", body: `a, b, c := strconv.Atoi("1")
_, _, _ = a, b, c`, msg: "assignment count mismatch: 3 lhs vs 2 rhs"},
		{name: "unsupported compound assign", body: `n := 1
n *= 2`, msg: "unsupported assign op *="},
		{name: "unsupported assign target", body: `n := 1
(n) = 2`, msg: "unsupported assignment target *ast.ParenExpr"},
		{name: "inc on string", body: `s := "a"
s++`, msg: "expected int, got string"},
		{name: "non-bool if condition", body: `if 1 {
}`, msg: "expected bool, got int64"},
		{name: "non-bool for condition", body: `for "x" {
}`, msg: "expected bool, got string"},
		{name: "range over int", body: `for range 3 {
}`, msg: "cannot range over int64"},
		{name: "range target not identifier", body: `m := map[string]any{}
for m["k"] = range []any{1} {
}`, msg: "range target must be identifier"},
		{name: "range assign to undeclared", body: `for k = range []any{1} {
}`, msg: `undefined variable "k"`},
		{name: "local const", body: `const c = 1`, msg: "unsupported local decl *ast.GenDecl"},
		{name: "labelled statement", body: `L:
for {
	break L
}`, msg: "unsupported statement *ast.LabeledStmt"},
		{name: "index assign on string", body: `s := "ab"
s[0] = 'c'`, msg: "cannot index-assign string"},
		{name: "index assign out of range", body: `b := []byte("a")
b[1] = 'c'`, msg: "index out of range"},
		{name: "unknown request field", body: `req.Nope = "x"`, msg: `unknown Request field "Nope"`},
		{name: "headers must keep their type", body: `req.Headers = map[string]any{}`, msg: "Request.Headers must be map[string][]string"},
		{name: "set field on non-object", body: `n := 1
n.X = 2`, msg: `cannot set field "X" on int64`},
		{name: "header values must be strings", body: `req.Headers["X"] = []any{1}`, msg: "expected string, got int64"},
		{name: "header value must be a slice", body: `req.Headers["X"] = "v"`, msg: "expected []any of strings, got string"},
		{name: "returns a non-error", body: `return "oops"`, msg: "hook returned non-error value string"},
		{name: "returns the hook's error", body: `return errors.New("denied")`, msg: "denied"},
		{name: "unbounded recursion", decls: `func loop(n int) int { return loop(n + 1) }`, body: `_ = loop(0)`, is: ErrCallDepth},
		{name: "string doubling hits memory budget", body: `s := "a"
for i := 0; i < 30; i++ {
	s = s + s
}`, is: ErrMemoryLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := runRequestHook(t, tc.decls, tc.body, &Request{Headers: map[string][]string{}}, RunOptions{MaxMemory: 64 << 10})
			if err == nil {
				t.Fatal("run succeeded, want an error")
			}
			if tc.msg != "" && !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("err = %q, want it to contain %q", err, tc.msg)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Fatalf("err = %v, want %v", err, tc.is)
			}
		})
	}
}

// A request hook may rewrite Method/Path/RawQuery/Body (a string body becomes
// bytes) and edit headers: SetHeader replaces, AddHeader appends, both
// canonicalise, DelHeader matches any case, and index assignment keeps the key
// verbatim. Missing headers are created on a nil map.
func TestRunRequestMutations(t *testing.T) {
	body := `req.Method = "PUT"
req.RawQuery = "a=1"
req.Body = "raw"
req.SetHeader("x-set", "1")
req.SetHeader("x-set", "2")
req.AddHeader("x-add", "1")
req.AddHeader("X-Add", "2")
req.DelHeader("x-DROP")
req.Headers["x-verbatim"] = []any{"v"}
req.Headers = req.Headers
req.Path = req.GetHeader("X-SET")`
	req := &Request{Method: "GET"}
	if err := runRequestHook(t, "", body, req, RunOptions{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if req.Method != "PUT" || req.RawQuery != "a=1" || string(req.Body) != "raw" || req.Path != "2" {
		t.Fatalf("fields = %q %q %q %q", req.Method, req.RawQuery, req.Body, req.Path)
	}
	want := map[string][]string{"X-Set": {"2"}, "X-Add": {"1", "2"}, "x-verbatim": {"v"}}
	if !reflect.DeepEqual(req.Headers, want) {
		t.Fatalf("headers = %v, want %v", req.Headers, want)
	}

	drop := &Request{Headers: map[string][]string{"X-Drop": {"a"}, "x-drop": {"b"}, "Keep": {"c"}}}
	if err := runRequestHook(t, "", `req.DelHeader("X-DROP")`, drop, RunOptions{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !reflect.DeepEqual(drop.Headers, map[string][]string{"Keep": {"c"}}) {
		t.Fatalf("DelHeader left %v", drop.Headers)
	}
}

// A response hook may set Status/Body/Headers and edit response headers, but
// unknown fields and badly typed headers fail.
func TestRunResponseMutations(t *testing.T) {
	compile := func(t *testing.T, body string) *Program {
		t.Helper()
		prog, err := Compile("response", hookPrelude+"func OnResponse(req *Request, resp *Response) error {\n"+body+"\nreturn nil\n}\n")
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		return prog
	}
	prog := compile(t, `if resp.Status == 404 && req.GetHeader("x-a") == "1" {
	resp.Status = 200
}
resp.Body = "patched " + string(resp.Body)
resp.SetHeader("x-new", "1")
resp.AddHeader("x-new", "2")
resp.DelHeader("CT")
resp.Headers = resp.Headers`)
	req := &Request{Headers: map[string][]string{"X-A": {"1"}}}
	resp := &Response{Status: 404, Headers: map[string][]string{"Ct": {"x"}}, Body: []byte("body")}
	if err := prog.RunResponse(context.Background(), req, resp, RunOptions{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if resp.Status != 200 || string(resp.Body) != "patched body" || !reflect.DeepEqual(resp.Headers, map[string][]string{"X-New": {"1", "2"}}) {
		t.Fatalf("resp = %d %q %v", resp.Status, resp.Body, resp.Headers)
	}

	for _, tc := range []struct{ body, msg string }{
		{`resp.Nope = 1`, `unknown Response field "Nope"`},
		{`resp.Headers = map[string]any{}`, "Response.Headers must be map[string][]string"},
		{`resp.Status = "ok"`, "expected int, got string"},
		{`req.Path = "/x"`, "request is read-only in response phase"},
		{`req.DelHeader("x")`, "request is read-only in response phase"},
	} {
		err := compile(t, tc.body).RunResponse(context.Background(), &Request{}, &Response{}, RunOptions{})
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: err = %v, want %q", tc.body, err, tc.msg)
		}
	}
}

// A program runs only in the phase it was compiled for, a nil context runs
// unbounded by time, and nil header maps are created before the hook sees them.
func TestRunPhaseGuardsAndDefaults(t *testing.T) {
	reqProg, err := Compile("request", "package hook\nfunc OnRequest(req *Request) error { req.SetHeader(\"a\", \"1\"); return nil }")
	if err != nil {
		t.Fatal(err)
	}
	respProg, err := Compile("response", "package hook\nfunc OnResponse(req *Request, resp *Response) error { resp.SetHeader(\"b\", req.GetHeader(\"a\")); return nil }")
	if err != nil {
		t.Fatal(err)
	}
	if err := reqProg.RunResponse(context.Background(), &Request{}, &Response{}, RunOptions{}); err == nil || err.Error() != `cannot run "request" hook as response hook` {
		t.Fatalf("request hook as response: %v", err)
	}
	if err := respProg.RunRequest(context.Background(), &Request{}, RunOptions{}); err == nil || err.Error() != `cannot run "response" hook as request hook` {
		t.Fatalf("response hook as request: %v", err)
	}
	req := &Request{}
	//nolint:staticcheck // a nil context is the case under test
	if err := reqProg.RunRequest(nil, req, RunOptions{}); err != nil || req.Headers["A"][0] != "1" {
		t.Fatalf("nil ctx run: err=%v headers=%v", err, req.Headers)
	}
	resp := &Response{}
	if err := respProg.RunResponse(context.Background(), &Request{}, resp, RunOptions{}); err != nil || !reflect.DeepEqual(resp.Headers, map[string][]string{"B": {""}}) {
		t.Fatalf("nil response headers: err=%v headers=%v", err, resp.Headers)
	}
}
