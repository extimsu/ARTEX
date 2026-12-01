package sandbox

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// proxyFixture is an EgressProxy whose policy allows *.target.test and
// 127.0.0.1/32 only. Its resolver is a table and its dialer records every
// address the proxy connects to, so a test can assert that a refused target
// was never dialled.
type proxyFixture struct {
	ep      *EgressProxy
	logPath string
	mu      sync.Mutex
	dialed  []string
}

func newProxyFixture(t *testing.T) *proxyFixture {
	t.Helper()
	f := &proxyFixture{logPath: filepath.Join(t.TempDir(), "egress.jsonl")}
	logger := NewEgressLogger("task-9", f.logPath, io.Discard)
	t.Cleanup(logger.Close)
	pol, err := NewEgressPolicy("task-9", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "app.target.test":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "private.target.test":
			return []netip.Addr{netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("fd00::5")}, nil
		case "rebind.target.test":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		f.mu.Lock()
		f.dialed = append(f.dialed, addr)
		f.mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	f.ep = NewEgressProxy(pol)
	return f
}

func (f *proxyFixture) dials() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.dialed)
}

// serveHTTP runs the HTTP proxy on a loopback listener and returns its address.
func (f *proxyFixture) serveHTTP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = f.ep.httpServer.Serve(ln) }()
	t.Cleanup(func() { _ = f.ep.httpServer.Close() })
	return ln.Addr().String()
}

// serveSOCKS runs the SOCKS5 proxy on a loopback listener and returns its address.
func (f *proxyFixture) serveSOCKS(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = f.ep.ServeSOCKS5(ctx, ln) }()
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	return ln.Addr().String()
}

// logEntry waits for an egress log line that match accepts.
func (f *proxyFixture) logEntry(t *testing.T, match func(EgressLogEntry) bool) EgressLogEntry {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		raw, _ := os.ReadFile(f.logPath)
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var e EgressLogEntry
			if json.Unmarshal([]byte(line), &e) == nil && match(e) {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no matching egress log entry in:\n%s", raw)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// echoServer is a loopback TCP server that echoes until the client half-closes.
func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// splitHostPortDefault applies the default port only when none is written, and
// rejects a written port that is not a number.
func TestSplitHostPortDefault(t *testing.T) {
	for _, tc := range []struct {
		raw      string
		host     string
		port     int
		wantFail bool
	}{
		{raw: "example.com", host: "example.com", port: 443},
		{raw: "example.com:8443", host: "example.com", port: 8443},
		{raw: "[2001:db8::1]:80", host: "2001:db8::1", port: 80},
		{raw: "[2001:db8::1]", host: "2001:db8::1", port: 443},
		{raw: "2001:db8::1", host: "2001:db8::1", port: 443},
		{raw: "example.com:https", wantFail: true},
		{raw: "example.com:", wantFail: true},
	} {
		host, port, err := splitHostPortDefault(tc.raw, 443)
		if tc.wantFail {
			if err == nil {
				t.Errorf("%q: got %q %d, want an error", tc.raw, host, port)
			}
			continue
		}
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("%q: got %q %d %v, want %q %d", tc.raw, host, port, err, tc.host, tc.port)
		}
	}
}

// A CONNECT to an in-scope target is tunnelled to the pinned address and logged
// with its byte count; every out-of-scope, private, metadata, rebinding or
// malformed target is refused with 403 and never dialled.
func TestEgressProxyConnectTunnelsOnlyAllowedTargets(t *testing.T) {
	f := newProxyFixture(t)
	proxy := f.serveHTTP(t)
	echoPort := echoServer(t)

	connect := func(target string) (net.Conn, *bufio.Reader) {
		t.Helper()
		c, err := net.DialTimeout("tcp", proxy, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		return c, bufio.NewReader(c)
	}

	target := "app.target.test:" + strconv.Itoa(echoPort)
	c, br := connect(target)
	const established = "HTTP/1.1 200 Connection Established\r\n\r\n"
	head := make([]byte, len(established))
	if _, err := io.ReadFull(br, head); err != nil || string(head) != established {
		t.Fatalf("CONNECT %s: %q %v", target, head, err)
	}
	_, _ = c.Write([]byte("ping"))
	_ = c.(*net.TCPConn).CloseWrite()
	if echoed, err := io.ReadAll(br); err != nil || string(echoed) != "ping" {
		t.Fatalf("tunnel echoed %q %v", echoed, err)
	}
	c.Close()
	e := f.logEntry(t, func(e EgressLogEntry) bool { return e.Protocol == "https-connect" && e.Decision == "allow" })
	if e.Host != "app.target.test" || e.Port != echoPort || e.ResolvedIP != "127.0.0.1" || e.Bytes != 8 || e.TaskID != "task-9" {
		t.Fatalf("allow entry = %+v", e)
	}
	if got := f.dials(); !slices.Equal(got, []string{"127.0.0.1:" + strconv.Itoa(echoPort)}) {
		t.Fatalf("dialled %v, want the pinned address only", got)
	}

	for _, target := range []string{
		"169.254.169.254:80",          // IMDS
		"[::ffff:169.254.169.254]:80", // IPv4-mapped IMDS
		"[fd00:ec2::254]:80",          // AWS IPv6 IMDS
		"[::1]:80",
		"10.0.0.1:443",
		"rebind.target.test:443",  // in-scope name resolving to IMDS
		"private.target.test:443", // in-scope name resolving only to private/IPv6
		"evil.example:443",
		"eviltarget.test:443",              // suffix without a label boundary
		"app.target.test.evil.example:443", // in-scope name as a prefix
		"127.0.0.1:0",                      // invalid port
		"127.0.0.1:65536",                  // invalid port
		"app.target.test:-1",               // invalid port
	} {
		c, br := connect(target)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("CONNECT %s: %v", target, err)
		}
		resp.Body.Close()
		c.Close()
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
			t.Errorf("CONNECT %s: status %d, want a refusal", target, resp.StatusCode)
		}
	}
	if got := f.dials(); len(got) != 1 {
		t.Fatalf("dialled %v, want no dial for a refused target", got)
	}
	e = f.logEntry(t, func(e EgressLogEntry) bool { return e.Host == "169.254.169.254" })
	if e.Decision != "deny" || e.Protocol != "https-connect" || e.Bytes != 0 {
		t.Fatalf("IMDS deny entry = %+v", e)
	}
}

// A CONNECT whose port is not a number is a 400 before any policy decision; an
// allowed CONNECT on a ResponseWriter that cannot be hijacked fails with 500
// instead of answering 200 without a tunnel.
func TestEgressProxyConnectRequestErrors(t *testing.T) {
	f := newProxyFixture(t)
	echoPort := echoServer(t)

	r := httptest.NewRequest(http.MethodConnect, "http://app.target.test/", nil)
	r.Host = "app.target.test:https"
	w := httptest.NewRecorder()
	f.ep.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bad CONNECT host") {
		t.Fatalf("non-numeric port: %d %q", w.Code, w.Body.String())
	}
	if got := f.dials(); len(got) != 0 {
		t.Fatalf("dialled %v for a malformed CONNECT", got)
	}

	r = httptest.NewRequest(http.MethodConnect, "http://app.target.test/", nil)
	r.Host = "app.target.test:" + strconv.Itoa(echoPort)
	w = httptest.NewRecorder()
	f.ep.ServeHTTP(w, r)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "hijacking unsupported") {
		t.Fatalf("no hijacker: %d %q", w.Code, w.Body.String())
	}
}

// A plain HTTP proxy request needs an absolute URL with a well-formed host; an
// https URL defaults to port 443; a refused target is a 403 and is logged.
func TestEgressProxyPlainHTTPRefusals(t *testing.T) {
	f := newProxyFixture(t)

	w := httptest.NewRecorder()
	f.ep.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/relative", nil))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "absolute URL required") {
		t.Fatalf("relative URL: %d %q", w.Code, w.Body.String())
	}

	r := httptest.NewRequest(http.MethodGet, "http://app.target.test/", nil)
	r.URL.Host = "app.target.test:http"
	w = httptest.NewRecorder()
	f.ep.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bad target host") {
		t.Fatalf("non-numeric port: %d %q", w.Code, w.Body.String())
	}

	for _, tc := range []struct {
		url  string
		host string
		port int
	}{
		{"https://evil.example/", "evil.example", 443},
		{"http://evil.example/", "evil.example", 80},
		{"http://169.254.169.254/latest/meta-data/", "169.254.169.254", 80},
		{"http://[fd00:ec2::254]/latest/meta-data/", "fd00:ec2::254", 80},
		{"http://rebind.target.test:8080/", "rebind.target.test", 8080},
		{"http://private.target.test/", "private.target.test", 80},
	} {
		w := httptest.NewRecorder()
		f.ep.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.url, nil))
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "egress denied") {
			t.Errorf("%s: %d %q, want 403 egress denied", tc.url, w.Code, w.Body.String())
			continue
		}
		e := f.logEntry(t, func(e EgressLogEntry) bool { return e.Host == tc.host && e.Port == tc.port })
		if e.Decision != "deny" || e.Protocol != "http" {
			t.Errorf("%s: log entry %+v, want a deny on http", tc.url, e)
		}
	}
	if got := f.dials(); len(got) != 0 {
		t.Fatalf("dialled %v for refused targets", got)
	}
}

// The proxy strips the hop-by-hop proxy headers (so a proxy credential never
// reaches the target) and relays the upstream status and headers.
func TestEgressProxyPlainHTTPStripsProxyHeaders(t *testing.T) {
	f := newProxyFixture(t)
	proxy := f.serveHTTP(t)
	var mu sync.Mutex
	var seen http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "short and stout")
	}))
	defer up.Close()
	port := up.Listener.Addr().(*net.TCPAddr).Port

	proxyURL, _ := url.Parse("http://agent:s3cret@" + proxy)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	req, _ := http.NewRequest(http.MethodGet, "http://app.target.test:"+strconv.Itoa(port)+"/brew", nil)
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Set("X-Client", "kept")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot || resp.Header.Get("X-Upstream") != "yes" || string(body) != "short and stout" {
		t.Fatalf("relayed %d %v %q", resp.StatusCode, resp.Header, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen.Get("Proxy-Authorization") != "" || seen.Get("Proxy-Connection") != "" || seen.Get("X-Client") != "kept" {
		t.Fatalf("upstream saw headers %v", seen)
	}
	e := f.logEntry(t, func(e EgressLogEntry) bool { return e.Protocol == "http" && e.Decision == "allow" })
	if e.Host != "app.target.test" || e.ResolvedIP != "127.0.0.1" || e.Bytes != int64(len(body)) {
		t.Fatalf("allow entry = %+v", e)
	}
}

// An allowed target that drops the connection is a 502 and an "error" entry,
// not an allow.
func TestEgressProxyPlainHTTPUpstreamFailure(t *testing.T) {
	f := newProxyFixture(t)
	proxy := f.serveHTTP(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	proxyURL, _ := url.Parse("http://" + proxy)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}}
	resp, err := client.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	e := f.logEntry(t, func(e EgressLogEntry) bool { return e.Protocol == "http" && e.Host == "127.0.0.1" })
	if e.Decision != "error" || e.Bytes != 0 {
		t.Fatalf("entry = %+v, want an error", e)
	}
}

// socksRequest is a SOCKS5 greeting (no auth) followed by one request.
func socksRequest(cmd, atyp byte, addr []byte, port uint16) []byte {
	b := []byte{0x05, 0x01, 0x00, 0x05, cmd, 0x00, atyp}
	if atyp == 0x03 {
		b = append(b, byte(len(addr)))
	}
	b = append(b, addr...)
	return binary.BigEndian.AppendUint16(b, port)
}

func socksReply(code byte) []byte { return []byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0} }

// socksExchange sends payload, half-closes, and returns everything the proxy
// wrote before it closed the connection.
func socksExchange(t *testing.T, addr string, payload []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	out, _ := io.ReadAll(c)
	return out
}

// Every malformed, unsupported or out-of-scope SOCKS5 request is refused
// without a dial: truncated input closes the connection, BIND and UDP
// ASSOCIATE answer 0x07, an unknown address type 0x08, and a target the policy
// denies 0x02, whichever address form names it.
func TestEgressProxySOCKS5Refusals(t *testing.T) {
	f := newProxyFixture(t)
	addr := f.serveSOCKS(t)
	greeting := []byte{0x05, 0x01, 0x00}
	greet := []byte{0x05, 0x00}
	with := func(parts ...[]byte) []byte { return slices.Concat(parts...) }
	loop4 := []byte{127, 0, 0, 1}
	imds4 := []byte{169, 254, 169, 254}
	ipv6 := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

	for _, tc := range []struct {
		name    string
		payload []byte
		want    []byte
	}{
		{"greeting with another version", []byte{0x04, 0x01, 0x00}, nil},
		{"greeting without a method count", []byte{0x05}, nil},
		{"greeting cut in the methods", []byte{0x05, 0x02, 0x00}, nil},
		{"request with another version", with(greeting, []byte{0x04, 0x01, 0x00, 0x01}, loop4, []byte{0, 80}), greet},
		{"request cut in the header", with(greeting, []byte{0x05, 0x01}), greet},
		{"BIND", socksRequest(0x02, 0x01, loop4, 80), with(greet, socksReply(0x07))},
		{"UDP ASSOCIATE", socksRequest(0x03, 0x01, loop4, 80), with(greet, socksReply(0x07))},
		{"unknown address type", with(greeting, []byte{0x05, 0x01, 0x00, 0x09}), with(greet, socksReply(0x08))},
		{"IPv4 address cut", with(greeting, []byte{0x05, 0x01, 0x00, 0x01, 127, 0}), greet},
		{"domain length missing", with(greeting, []byte{0x05, 0x01, 0x00, 0x03}), greet},
		{"domain cut", with(greeting, []byte{0x05, 0x01, 0x00, 0x03, 10, 'a', 'b'}), greet},
		{"IPv6 address cut", with(greeting, []byte{0x05, 0x01, 0x00, 0x04, 0, 0}), greet},
		{"port cut", with(greeting, []byte{0x05, 0x01, 0x00, 0x01}, loop4, []byte{0}), greet},
		{"IMDS by IPv4", socksRequest(0x01, 0x01, imds4, 80), with(greet, socksReply(0x02))},
		{"loopback by IPv6", socksRequest(0x01, 0x04, ipv6("::1"), 80), with(greet, socksReply(0x02))},
		{"IMDS by IPv4-mapped IPv6", socksRequest(0x01, 0x04, ipv6("::ffff:169.254.169.254"), 80), with(greet, socksReply(0x02))},
		{"IMDS literal in the domain field", socksRequest(0x01, 0x03, []byte("169.254.169.254"), 80), with(greet, socksReply(0x02))},
		{"bracketed IPv6 in the domain field", socksRequest(0x01, 0x03, []byte("[::1]"), 80), with(greet, socksReply(0x02))},
		{"out-of-scope domain", socksRequest(0x01, 0x03, []byte("evil.example"), 443), with(greet, socksReply(0x02))},
		{"in-scope name rebinding to IMDS", socksRequest(0x01, 0x03, []byte("rebind.target.test"), 80), with(greet, socksReply(0x02))},
		{"port zero", socksRequest(0x01, 0x01, loop4, 0), with(greet, socksReply(0x02))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := socksExchange(t, addr, tc.payload); !slices.Equal(got, tc.want) {
				t.Fatalf("proxy wrote %x, want %x", got, tc.want)
			}
		})
	}
	if got := f.dials(); len(got) != 0 {
		t.Fatalf("dialled %v for refused requests", got)
	}
	e := f.logEntry(t, func(e EgressLogEntry) bool { return e.Host == "rebind.target.test" })
	if e.Decision != "deny" || e.Protocol != "socks5" || e.ResolvedIP != "169.254.169.254" {
		t.Fatalf("rebind entry = %+v", e)
	}
}

// An allowed SOCKS5 CONNECT, by domain or by IPv4, answers success, relays
// both ways to the pinned address and logs the byte count.
func TestEgressProxySOCKS5ConnectRelays(t *testing.T) {
	f := newProxyFixture(t)
	addr := f.serveSOCKS(t)
	echoPort := echoServer(t)
	for _, tc := range []struct {
		name string
		req  []byte
		host string
	}{
		{"domain", socksRequest(0x01, 0x03, []byte("app.target.test"), uint16(echoPort)), "app.target.test"},
		{"IPv4", socksRequest(0x01, 0x01, []byte{127, 0, 0, 1}, uint16(echoPort)), "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Write(tc.req)
			head := make([]byte, 12)
			if _, err := io.ReadFull(c, head); err != nil || !slices.Equal(head, slices.Concat([]byte{0x05, 0x00}, socksReply(0x00))) {
				t.Fatalf("reply %x %v", head, err)
			}
			_, _ = c.Write([]byte("ping"))
			_ = c.(*net.TCPConn).CloseWrite()
			if echoed, err := io.ReadAll(c); err != nil || string(echoed) != "ping" {
				t.Fatalf("relay echoed %q %v", echoed, err)
			}
			e := f.logEntry(t, func(e EgressLogEntry) bool { return e.Protocol == "socks5" && e.Host == tc.host })
			if e.Decision != "allow" || e.Port != echoPort || e.ResolvedIP != "127.0.0.1" || e.Bytes != 8 {
				t.Fatalf("allow entry = %+v", e)
			}
		})
	}
}

// acceptErrListener fails every Accept with err.
type acceptErrListener struct {
	net.Listener
	err error
}

func (l acceptErrListener) Accept() (net.Conn, error) { return nil, l.err }

// ServeSOCKS5 returns an Accept error, except a closed listener or a cancelled
// context, which are a normal stop.
func TestServeSOCKS5AcceptErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ep := NewEgressProxy(&EgressPolicy{})
	boom := errors.New("accept failed")
	if err := ep.ServeSOCKS5(context.Background(), acceptErrListener{ln, boom}); !errors.Is(err, boom) {
		t.Fatalf("accept error: %v, want it returned", err)
	}
	if err := ep.ServeSOCKS5(context.Background(), acceptErrListener{ln, net.ErrClosed}); err != nil {
		t.Fatalf("closed listener: %v, want nil", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ep.ServeSOCKS5(ctx, acceptErrListener{ln, boom}); err != nil {
		t.Fatalf("cancelled context: %v, want nil", err)
	}
}

// refused waits until nothing listens on addr any more.
func refused(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return
		}
		c.Close()
		if time.Now().After(deadline) {
			t.Fatalf("%s still accepts connections", addr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ListenAndServe fails on an address it cannot bind, and closes the HTTP side
// when the SOCKS5 side fails.
func TestEgressProxyListenAndServe(t *testing.T) {
	ep := NewEgressProxy(&EgressPolicy{})
	if err := ep.ListenAndServe(context.Background(), "127.0.0.1:99999", ""); err == nil || !strings.Contains(err.Error(), "listen http proxy") {
		t.Fatalf("bad http address: %v", err)
	}

	ep = NewEgressProxy(&EgressPolicy{})
	if err := ep.ListenAndServe(context.Background(), "127.0.0.1:0", "127.0.0.1:99999"); err == nil || !strings.Contains(err.Error(), "listen socks5 proxy") {
		t.Fatalf("bad socks address: %v", err)
	}
	refused(t, ep.httpLn.Addr().String())
	// Not covered: a started ListenAndServe stopped by ctx. ServeSOCKS5 writes
	// p.socksLn while Close reads it, which the race detector reports.

	if err := NewEgressProxy(&EgressPolicy{}).Close(); err != nil {
		t.Fatalf("Close without listeners: %v", err)
	}
}
