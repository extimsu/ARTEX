package intercept

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Step 2.1: the pinned dialer of the platform-owned HTTP clients. Without a
// database: a dial that would open a request is covered by the PostgreSQL
// tests in target_dial_pg_test.go.

// dialRecorder is a base dialer for tests. It records every address it is
// asked to connect to, connects the routed ones (TEST-NET addresses) to local
// listeners and loopback addresses to themselves, and refuses the rest.
type dialRecorder struct {
	mu     sync.Mutex
	routes map[string]string
	refuse map[string]bool
	dialed []string
}

func newDialRecorder() *dialRecorder {
	return &dialRecorder{routes: map[string]string{}, refuse: map[string]bool{}}
}

func (d *dialRecorder) route(addr, to string) {
	d.mu.Lock()
	d.routes[addr] = to
	d.mu.Unlock()
}

func (d *dialRecorder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, addr)
	to, ok := d.routes[addr]
	refused := d.refuse[addr]
	d.mu.Unlock()
	if !ok && strings.HasPrefix(addr, "127.0.0.1:") {
		to, ok = addr, true
	}
	if refused || !ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused by the test dialer")}
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

func (d *dialRecorder) calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.dialed)
}

// pinnedServer is a listener that counts its requests; port is its port.
func pinnedServer(t *testing.T, body string) (srv *httptest.Server, hits *atomic.Int64, port string) {
	t.Helper()
	hits = &atomic.Int64{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	return srv, hits, port
}

// dialGate is a gate fixture whose base dialer is a dialRecorder.
func dialGate(t *testing.T) (*gateFixture, *dialRecorder) {
	t.Helper()
	g := newGate(t)
	rec := newDialRecorder()
	g.ic.SetBaseDialer(rec.dial)
	return g, rec
}

func (g *gateFixture) pin(host string, port int, ips ...string) *db.TargetPin {
	g.store.mu.Lock()
	defer g.store.mu.Unlock()
	p := &db.TargetPin{ID: int64(len(g.store.pins) + 1), Host: host, Port: port, Version: 1, Status: db.TargetPinActive, PinnedIPs: ips}
	g.store.pins = append(g.store.pins, p)
	return p
}

// pinnedClient is a client built like the platform's: the redirect policy and
// the pinned dialer, keep-alive off.
func pinnedClient(scoped bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = PinnedDialer("WebFetch", scoped)
	tr.DisableKeepAlives = true
	return &http.Client{Transport: tr, CheckRedirect: RedirectCheck("WebFetch")}
}

func get(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// With the gate off, or with no scope in a client built without one, the dial
// is the dial of today: the address as received, no lookup, no store access.
func TestPinnedDialGateOffIsPlainDial(t *testing.T) {
	g, rec := dialGate(t)
	srv, hits, port := pinnedServer(t, "plain")
	rec.route("app.example.com:"+port, srv.Listener.Addr().String())
	g.res.set("app.example.com", "203.0.113.7")

	conn, err := PinnedDialer("WebFetch", false)(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("no scope: %v", err)
	}
	conn.Close()
	for name, scope := range map[string]TargetScope{
		"no flag":  {TaskID: "7", WaitBound: time.Minute, Interceptor: g.ic},
		"flag off": {TaskID: "7", Enabled: func() bool { return false }, WaitBound: time.Minute, Interceptor: g.ic},
	} {
		if body, err := get(WithTargetScope(context.Background(), scope), pinnedClient(true), "http://app.example.com:"+port+"/"); err != nil || body != "plain" {
			t.Fatalf("%s: %q, %v", name, body, err)
		}
	}
	if got := rec.calls(); len(got) != 2 || got[0] != "app.example.com:"+port || got[1] != got[0] {
		t.Fatalf("dialled %v, want the address as received", got)
	}
	if hits.Load() != 2 || g.store.reads != 0 || len(g.store.logged) != 0 || g.res.total() != 0 {
		t.Fatalf("hits=%d, %d store reads, %d rows, %d lookups; want none but the hits", hits.Load(), g.store.reads, len(g.store.logged), g.res.total())
	}
}

// A client built for a scope never dials without one: a lost context value
// fails closed, nothing is dialled.
func TestPinnedDialScopeLostFailsClosed(t *testing.T) {
	srv, hits, _ := pinnedServer(t, "unbound")
	_, err := PinnedDialer("WebFetch", true)(context.Background(), "tcp", srv.Listener.Addr().String())
	if err == nil || !strings.Contains(err.Error(), TargetGateUnavailable) || !strings.Contains(err.Error(), "did not reach the connection") {
		t.Fatalf("dial without the scope: %v", err)
	}
	if _, err := get(context.Background(), pinnedClient(true), srv.URL); err == nil || !strings.Contains(err.Error(), TargetGateUnavailable) {
		t.Fatalf("fetch without the scope: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached the server", hits.Load())
	}
}

// Every way the gate cannot decide fails closed with TARGET_GATE_UNAVAILABLE,
// dials nothing, and logs one decided row where there is a store and a scope.
func TestPinnedDialScopeUnreadableFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		setup         func(g *gateFixture)
		network, addr string
		rows          int
	}{
		{"nil interceptor", func(g *gateFixture) { g.scope.Interceptor = nil }, "tcp", "app.example.com:443", 0},
		{"task id", func(g *gateFixture) { g.scope.TaskID = "seven" }, "tcp", "app.example.com:443", 0},
		{"rules", func(g *gateFixture) { g.store.fail["BlockRules"] = errors.New("down") }, "tcp", "app.example.com:443", 1},
		{"pins", func(g *gateFixture) { g.store.fail["ScopePins"] = errors.New("down") }, "tcp", "app.example.com:443", 1},
		{"exemptions", func(g *gateFixture) { g.store.fail["Exemptions"] = errors.New("down") }, "tcp", "app.example.com:443", 1},
		{"address", nil, "tcp", "app.example.com", 1},
		{"port", nil, "tcp", "app.example.com:0", 1},
		{"network", nil, "udp", "app.example.com:443", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, rec := dialGate(t)
			g.res.set("app.example.com", "203.0.113.7")
			g.pin("app.example.com", 443, "203.0.113.7")
			if tc.setup != nil {
				tc.setup(g)
			}
			_, err := PinnedDialer("WebFetch", true)(g.ctx(), tc.network, tc.addr)
			if err == nil || !strings.Contains(err.Error(), TargetGateUnavailable) {
				t.Fatalf("dial: %v, want TARGET_GATE_UNAVAILABLE", err)
			}
			if got := rec.calls(); len(got) != 0 {
				t.Fatalf("dialled %v", got)
			}
			if got := g.store.outcomes(); len(got) != tc.rows || tc.rows == 1 && got[0] != "denied/gate_unavailable" {
				t.Fatalf("rows = %v, want %d gate_unavailable", got, tc.rows)
			}
		})
	}
}

// A pinned name is dialled at the address the lookup returned and the pin
// holds, never by the name.
func TestPinnedDialConnectsOnlyToPinnedAddresses(t *testing.T) {
	g, rec := dialGate(t)
	srv, hits, port := pinnedServer(t, "pinned")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	g.res.set("app.example.com", "203.0.113.7")
	g.pin("app.example.com", atoiPort(t, port), "203.0.113.7")

	if body, err := get(g.ctx(), pinnedClient(true), "http://app.example.com:"+port+"/"); err != nil || body != "pinned" {
		t.Fatalf("pinned fetch: %q, %v", body, err)
	}
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port}) || hits.Load() != 1 {
		t.Fatalf("dialled %v, hits %d; want the pinned address only", got, hits.Load())
	}
}

// A name that does not resolve at the dial is blocked without a request (the
// fixture has no database: a request would fail the test), nothing is dialled.
func TestPinnedDialResolveFailureBlocksWithoutRequest(t *testing.T) {
	g, rec := dialGate(t)
	g.pin("app.example.com", 443, "203.0.113.7")
	g.res.mu.Lock()
	g.res.errs["app.example.com"] = errors.New("no such host")
	g.res.mu.Unlock()
	_, err := PinnedDialer("WebFetch", true)(g.ctx(), "tcp", "app.example.com:443")
	if err == nil || !strings.Contains(err.Error(), TargetResolveFailed) || !strings.Contains(err.Error(), "app.example.com:443") {
		t.Fatalf("dial: %v", err)
	}
	if got := g.store.outcomes(); len(got) != 1 || got[0] != "denied/resolve_failed" || len(rec.calls()) != 0 {
		t.Fatalf("rows %v, dialled %v", got, rec.calls())
	}
}

// An asset block rule on an address the dial resolves wins over the pin.
func TestPinnedDialBlockRuleOnDialAddress(t *testing.T) {
	g, rec := dialGate(t)
	g.pin("app.example.com", 443, "203.0.113.7", "203.0.113.8")
	g.res.set("app.example.com", "203.0.113.8")
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "203.0.113.8"}}
	_, err := PinnedDialer("WebFetch", true)(g.ctx(), "tcp", "app.example.com:443")
	if err == nil || !strings.Contains(err.Error(), TargetRuleBlocked) {
		t.Fatalf("dial: %v", err)
	}
	if got := g.store.outcomes(); len(got) != 1 || got[0] != "denied/rule_blocked" || len(rec.calls()) != 0 {
		t.Fatalf("rows %v, dialled %v", got, rec.calls())
	}
}

// A derived exemption is dialled as received and never resolved, wherever its
// name points: an LLM gateway on an internal address, the recording proxy on
// loopback.
func TestPinnedDialDerivedExemptionDialsByName(t *testing.T) {
	g, rec := dialGate(t)
	srv, hits, port := pinnedServer(t, "gateway")
	rec.route("llm.example:"+port, srv.Listener.Addr().String())
	g.res.set("llm.example", "10.0.0.5")
	proxy := srv.Listener.Addr().String()
	g.ic.SetDerivedExemptions(func() []string { return []string{"https://llm.example:" + port, "http://" + proxy} })

	for _, addr := range []string{"llm.example:" + port, proxy} {
		conn, err := PinnedDialer("WebFetch", true)(g.ctx(), "tcp", addr)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		conn.Close()
	}
	if got := rec.calls(); !slices.Equal(got, []string{"llm.example:" + port, proxy}) || g.res.total() != 0 || hits.Load() != 0 {
		t.Fatalf("dialled %v, %d lookups; want the addresses as received and no lookup", got, g.res.total())
	}
}

// The pinned dialer opens the connection itself: no proxy chooses its address.
// A pin marked name-only, and an upstream proxy set for other traffic, change
// nothing: the dial goes to the pinned address it compared, never to the name.
// (An answer outside the pin opens a request: target_dial_pg_test.go.)
func TestPinnedDialNameOnlyPinStillDialsPinnedAddress(t *testing.T) {
	for _, tc := range []struct {
		name    string
		marked  bool
		proxied bool
	}{{"marked pin", true, false}, {"upstream proxy now", false, true}, {"both", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			g, rec := dialGate(t)
			srv, _, port := pinnedServer(t, "pinned")
			rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
			rec.route("app.example.com:"+port, srv.Listener.Addr().String())
			g.res.set("app.example.com", "203.0.113.7")
			g.pin("app.example.com", atoiPort(t, port), "203.0.113.7").NameOnlyEffective = tc.marked
			g.ic.SetUpstreamProxyCheck(func() bool { return tc.proxied })
			g.ic.SetToolProxyCheck(func(string) bool { return tc.proxied })
			if body, err := get(g.ctx(), pinnedClient(true), "http://app.example.com:"+port+"/"); err != nil || body != "pinned" {
				t.Fatalf("fetch: %q, %v", body, err)
			}
			if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port}) {
				t.Fatalf("dialled %v, want the pinned address", got)
			}
		})
	}
}

// A grant covers the name, not the connection: the dial binds the resolved
// addresses the decision compared, like an address-pinned cover, also while an
// upstream proxy is set for other traffic (the dial does not go through it).
func TestPinnedDialScopeGrantDialsResolvedAddress(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proxied bool
		want    string
	}{
		{"direct", false, "127.0.0.1:"}, {"proxy set for other traffic", true, "127.0.0.1:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, rec := dialGate(t)
			srv, _, port := pinnedServer(t, "grant-dial")
			g.res.set("app.lab.test", "127.0.0.1")
			g.store.grants = []db.ScopeEgress{{Kind: "domain", Value: "lab.test"}}
			g.ic.SetUpstreamProxyCheck(func() bool { return tc.proxied })
			if tc.proxied {
				rec.route("app.lab.test:"+port, srv.Listener.Addr().String())
			}
			if body, err := get(g.ctx(), pinnedClient(true), "http://app.lab.test:"+port+"/"); err != nil || body != "grant-dial" {
				t.Fatalf("fetch: %q, %v", body, err)
			}
			got := rec.calls()
			if len(got) != 1 || !strings.HasPrefix(got[0], tc.want) {
				t.Fatalf("dialled %v, want one dial to %s<port>", got, tc.want)
			}
		})
	}
}

// The dial reads its address as the check reads the URL: same key for case,
// trailing dot, Unicode, IPv6 brackets and IPv4-mapped IPv6. net/http dials the
// ASCII form of a Unicode name with the scheme's port written (S3).
func TestPinnedDialNormalisesLikeTheCheck(t *testing.T) {
	for _, tc := range []struct{ rawURL, addr string }{
		{"https://App.Example.COM./x", "App.Example.COM.:443"},
		{"http://bücher.example/", "xn--bcher-kva.example:80"},
		{"https://[2001:DB8::1]:8443/", "[2001:db8::1]:8443"},
		{"http://[::ffff:192.0.2.1]/", "[::ffff:192.0.2.1]:80"},
	} {
		want, err := urlTarget(tc.rawURL)
		if err != nil {
			t.Fatal(err)
		}
		got, err := addrTarget("tcp", tc.addr)
		if err != nil || got != want {
			t.Errorf("%s: dial key %+v (%v), check key %+v", tc.addr, got, err, want)
		}
	}
	var dialled string
	tr := &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = addr
		return nil, errors.New("recorded")
	}}
	_, _ = (&http.Client{Transport: tr}).Get("http://bücher.example/")
	if dialled != "xn--bcher-kva.example:80" {
		t.Fatalf("net/http dialled %q, want the ASCII name and the scheme's port", dialled)
	}
}

// Concurrent dials of one host share one lookup; the cached answer is not
// used, and the cache holds the new answer afterwards.
func TestPinnedDialFreshLookupCollapsed(t *testing.T) {
	g, rec := dialGate(t)
	srv, _, port := pinnedServer(t, "fresh")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	g.pin("app.example.com", atoiPort(t, port), "203.0.113.7")
	g.res.set("app.example.com", "203.0.113.9")
	if _, err := g.ic.resolve.lookup(context.Background(), "app.example.com", false); err != nil {
		t.Fatal(err)
	}
	// The cache now holds 203.0.113.9, which no pin covers: a dial that used it
	// would open a request, which this fixture cannot.
	g.res.set("app.example.com", "203.0.113.7")
	hold := make(chan struct{})
	g.res.mu.Lock()
	g.res.hold = hold
	g.res.mu.Unlock()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			conn, err := PinnedDialer("WebFetch", true)(g.ctx(), "tcp", "app.example.com:"+port)
			if err == nil {
				conn.Close()
			}
			errs <- err
		})
	}
	eventually(t, "the shared lookup", func() bool { return g.res.lookups("app.example.com") == 2 })
	time.Sleep(100 * time.Millisecond)
	close(hold)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
	}
	if n := g.res.lookups("app.example.com"); n != 2 {
		t.Fatalf("%d lookups, want the cached one and one shared by both dials", n)
	}
	g.ic.resolve.mu.Lock()
	cached := g.ic.resolve.entries["app.example.com"].ips
	g.ic.resolve.mu.Unlock()
	if !slices.Equal(cached, []string{"203.0.113.7"}) || !slices.Equal(rec.calls(), []string{"203.0.113.7:" + port, "203.0.113.7:" + port}) {
		t.Fatalf("cache %v, dialled %v", cached, rec.calls())
	}
}

// The compared addresses are tried in canonical order, the first that accepts
// wins; tcp4 skips the IPv6 ones.
func TestPinnedDialTriesAddressesInOrder(t *testing.T) {
	g, rec := dialGate(t)
	srv, _, port := pinnedServer(t, "second")
	rec.refuse["203.0.113.7:"+port] = true
	rec.route("203.0.113.8:"+port, srv.Listener.Addr().String())
	g.pin("app.example.com", atoiPort(t, port), "203.0.113.7", "203.0.113.8")
	g.res.set("app.example.com", "203.0.113.8", "203.0.113.7")
	if body, err := get(g.ctx(), pinnedClient(true), "http://app.example.com:"+port+"/"); err != nil || body != "second" {
		t.Fatalf("fetch: %q, %v", body, err)
	}
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port, "203.0.113.8:" + port}) {
		t.Fatalf("dialled %v", got)
	}

	g, rec = dialGate(t)
	rec.route("203.0.113.8:"+port, srv.Listener.Addr().String())
	g.pin("app.example.com", atoiPort(t, port), "2001:db8::1", "203.0.113.8")
	g.res.set("app.example.com", "2001:db8::1", "203.0.113.8")
	conn, err := PinnedDialer("WebFetch", true)(g.ctx(), "tcp4", "app.example.com:"+port)
	if err != nil {
		t.Fatalf("tcp4: %v", err)
	}
	conn.Close()
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.8:" + port}) {
		t.Fatalf("tcp4 dialled %v, want the IPv4 address only", got)
	}
}

// S1: the context net/http passes to DialContext carries the values of the
// request's context. The client is built without a scope (scoped=false), so
// only the request's context can send the dial down the pinned path.
func TestPinnedDialSeesScopeInDialContext(t *testing.T) {
	g, rec := dialGate(t)
	srv, _, port := pinnedServer(t, "scoped")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	g.pin("app.example.com", atoiPort(t, port), "203.0.113.7")
	g.res.set("app.example.com", "203.0.113.7")
	if body, err := get(g.ctx(), pinnedClient(false), "http://app.example.com:"+port+"/"); err != nil || body != "scoped" {
		t.Fatalf("fetch: %q, %v", body, err)
	}
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port}) || g.res.lookups("app.example.com") != 1 {
		t.Fatalf("dialled %v after %d lookups, want the pinned path", got, g.res.lookups("app.example.com"))
	}
}

// S4: dialling the pinned address keeps HTTPS verified against the name of
// the request. A name the certificate does not hold fails verification.
func TestPinnedDialHTTPSVerifiesName(t *testing.T) {
	g, rec := dialGate(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("verified")) }))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	// httptest's certificate holds example.com.
	for _, host := range []string{"example.com", "other.example"} {
		g.pin(host, atoiPort(t, port), "203.0.113.7")
		g.res.set(host, "203.0.113.7")
	}
	client := pinnedClient(true)
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
	if body, err := get(g.ctx(), client, "https://example.com:"+port+"/"); err != nil || body != "verified" {
		t.Fatalf("https by the pinned address: %q, %v", body, err)
	}
	_, err := get(g.ctx(), client, "https://other.example:"+port+"/")
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("a name the certificate does not hold: %v, want a verification error", err)
	}
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port, "203.0.113.7:" + port}) {
		t.Fatalf("dialled %v", got)
	}
}

// S6: with keep-alive off (as Norma sets it on a transport with a dialer, and
// the custom tool on its own), a second fetch of one client dials again: a pin
// changed in between applies to it.
func TestPinnedDialNoReuseAcrossCalls(t *testing.T) {
	g, rec := dialGate(t)
	srv, _, port := pinnedServer(t, "again")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	rec.route("203.0.113.8:"+port, srv.Listener.Addr().String())
	p := atoiPort(t, port)
	g.pin("app.example.com", p, "203.0.113.7")
	g.res.set("app.example.com", "203.0.113.7")
	client := pinnedClient(true)
	u := "http://app.example.com:" + port + "/"
	if _, err := get(g.ctx(), client, u); err != nil {
		t.Fatal(err)
	}
	g.store.revoke("app.example.com", p)
	g.pin("app.example.com", p, "203.0.113.8")
	g.res.set("app.example.com", "203.0.113.8")
	if _, err := get(g.ctx(), client, u); err != nil {
		t.Fatal(err)
	}
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port, "203.0.113.8:" + port}) {
		t.Fatalf("dialled %v, want a new dial under the new pin", got)
	}
}

// S5: the redirected request keeps the original request's context, so the
// hop's redirect check and the hop's dial read the same target scope.
func TestRedirectContextCarriesScope(t *testing.T) {
	g, rec := dialGate(t)
	final, finalHits, finalKey := hopServer(t, "")
	start, _, startKey := hopServer(t, final.URL+"/final")
	for _, key := range []string{startKey, finalKey} {
		host, port, _ := net.SplitHostPort(key)
		g.pin(host, atoiPort(t, port), host)
	}
	var hopScope TargetScope
	var hopOK bool
	client := pinnedClient(true)
	policy := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		hopScope, hopOK = TargetScopeFromContext(req.Context())
		return policy(req, via)
	}
	if body, err := get(g.ctx(), client, start.URL+"/start"); err != nil || body != "hop-reached" || finalHits.Load() != 1 {
		t.Fatalf("redirect: %q, %v", body, err)
	}
	if !hopOK || hopScope.TaskID != g.scope.TaskID || hopScope.Interceptor != g.ic {
		t.Fatalf("hop context scope = %+v (%v), want the scope of the call", hopScope, hopOK)
	}
	if got := rec.calls(); !slices.Equal(got, []string{startKey, finalKey}) {
		t.Fatalf("dialled %v, want the origin then the hop through the pinned path", got)
	}
}

// D-2: a request raised for traffic a proxy carries says the platform does not
// bind that connection, and that its own connections stay bound.
func TestNameOnlyReasonSaysConnectionNotBound(t *testing.T) {
	scope := TargetScope{TaskID: "7"}
	r := target("app.example.com", 443, "203.0.113.7")
	for _, sentence := range []string{
		"For traffic through a proxy this approval is name-only: the platform does not bind that connection to these addresses.",
		"A connection the platform opens itself, without a proxy, still goes only to the addresses listed.",
	} {
		if got := targetReason(scope, r, nil, true); !strings.Contains(got, sentence) {
			t.Fatalf("name-only reason = %q, want %q", got, sentence)
		}
	}
	if got := targetReason(scope, r, nil, false); strings.Contains(got, "does not bind") {
		t.Fatalf("reason without the upstream proxy = %q", got)
	}
}

// D-2: the first-use row of an unmarked pin used while the upstream proxy is
// set records the pin as name-only.
func TestPinUsedRecordsEffectiveNameOnly(t *testing.T) {
	g := newGate(t)
	g.res.set("app.example.com", "203.0.113.7")
	g.pin("app.example.com", 443, "203.0.113.7")
	g.ic.SetUpstreamProxyCheck(func() bool { return true })
	g.passes("pinned", g.fetch(appURL))
	if got := g.store.outcomes(); len(got) != 1 || got[0] != "allowed/pin_match" || !g.store.logged[0].Audit.Targets[0].NameOnlyEffective {
		t.Fatalf("rows %v, target %+v; want a name-only first use", got, g.store.logged[0].Audit.Targets[0])
	}
}

// IsTargetBlocked recognises a refusal of the gate, also wrapped by net/http,
// and nothing else.
func TestIsTargetBlocked(t *testing.T) {
	de := &dialError{code: TargetRuleBlocked, target: "app.example.com:443", reason: "blocked"}
	for _, err := range []error{de, fmt.Errorf("dial: %w", de), &url.Error{Op: "Get", URL: "http://app.example.com/", Err: de}} {
		if code, ok := IsTargetBlocked(err); !ok || code != TargetRuleBlocked {
			t.Errorf("IsTargetBlocked(%v) = %q %v, want %s", err, code, ok, TargetRuleBlocked)
		}
	}
	for _, err := range []error{nil, errors.New("connection refused"), &net.OpError{Op: "dial", Err: errors.New("refused")}} {
		if code, ok := IsTargetBlocked(err); ok {
			t.Errorf("IsTargetBlocked(%v) = %q, want not a gate refusal", err, code)
		}
	}
}

// The dial key accepts one host:port of the right network only: another
// network, a range, an empty host, a missing, zero or out-of-range port are
// refused. Accepted forms normalise like the TCP key.
func TestDialAddressRefusesMalformed(t *testing.T) {
	for _, tc := range []struct {
		network, addr string
		udp           bool
	}{
		{"udp", "app.example.com:53", false},
		{"tcp", "app.example.com:53", true},
		{"udp", "10.0.0.0/8:53", true},
		{"udp", ":53", true},
		{"udp", "app.example.com", true},
		{"udp", "app.example.com:0", true},
		{"udp", "app.example.com:65536", true},
		{"udp", "app.example.com:domain", true},
	} {
		read := addrTarget
		if tc.udp {
			read = addrTargetUDP
		}
		if got, err := read(tc.network, tc.addr); err == nil {
			t.Errorf("%s %s (udp=%v): %+v, want an error", tc.network, tc.addr, tc.udp, got)
		}
	}
	for addr, want := range map[string]Target{
		"2130706433:53":         {Kind: TargetIP, Host: "127.0.0.1", Port: 53},
		"[::ffff:192.0.2.1]:53": {Kind: TargetIP, Host: "192.0.2.1", Port: 53},
		"App.Example.COM.:53":   {Kind: TargetDomain, Host: "app.example.com", Port: 53},
	} {
		if got, err := addrTargetUDP("udp4", addr); err != nil || got != want {
			t.Errorf("%s: %+v %v, want %+v", addr, got, err, want)
		}
	}
}

// A scope whose gate is off and that carries no interceptor dials as received.
func TestPinnedDialGateOffWithoutInterceptor(t *testing.T) {
	srv, _, _ := pinnedServer(t, "plain")
	ctx := WithTargetScope(context.Background(), TargetScope{TaskID: "7", Enabled: func() bool { return false }})
	conn, err := PinnedDialer("WebFetch", true)(ctx, "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("gate off, no interceptor: %v", err)
	}
	conn.Close()
}

// The reason of a request raised at the dial names the addresses of a name,
// and an IP literal on its own.
func TestNotCoveredReasons(t *testing.T) {
	scope := TargetScope{TaskID: "7"}
	ip := TargetRequest{Host: "198.51.100.7", Port: 443, Kind: TargetIP, ResolvedIPs: []string{"198.51.100.7"}}
	if got, want := notCovered(ip, scope), "198.51.100.7 is not approved for task 7"; got != want {
		t.Errorf("IP literal: %q, want %q", got, want)
	}
	name := target("app.example.com", 443, "203.0.113.7", "203.0.113.8")
	if got, want := notCovered(name, scope), "app.example.com resolves to 203.0.113.7, 203.0.113.8 and is not approved for task 7"; got != want {
		t.Errorf("name: %q, want %q", got, want)
	}
}

// socksGate is a dial gate with global block rules on a name, an address and a
// range, and names that resolve on either side of them.
func socksGate(t *testing.T) (*gateFixture, *dialRecorder) {
	t.Helper()
	g, rec := dialGate(t)
	g.store.rules = []db.AssetInterceptRule{
		{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example"},
		{Enabled: true, Kind: "exact_ip", Pattern: "203.0.113.66"},
		{Enabled: true, Kind: "cidr", Pattern: "198.51.100.0/24"},
	}
	g.res.set("app.example.com", "203.0.113.7")
	g.res.set("rebind.example", "198.51.100.9")
	g.res.set("mixed.example", "203.0.113.7", "198.51.100.9")
	g.res.set("dual.example", "2001:db8::1", "203.0.113.7")
	g.res.set("v6only.example", "2001:db8::1")
	g.res.mu.Lock()
	g.res.errs["gone.example"] = errors.New("no such host")
	g.res.mu.Unlock()
	return g, rec
}

// socksBlocked are hosts socksGate blocks: by name before any lookup, by an
// address the lookup returns, and as an IP literal in dotted, decimal, hex and
// IPv4-mapped IPv6 form, or inside a blocked range.
var socksBlocked = []struct {
	host    string
	lookups int
}{
	{"blocked.example", 0},
	{"Blocked.Example.", 0},
	{"rebind.example", 1},
	{"mixed.example", 1},
	{"203.0.113.66", 0},
	{"3405803842", 0},
	{"0xcb007142", 0},
	{"[::ffff:203.0.113.66]", 0},
	{"198.51.100.200", 0},
}

// Without an enabled scope DialSOCKS5 still enforces the global asset block
// rules, whatever form names the target, and dials nothing for a blocked one.
// An allowed name is dialled at the address it was checked on, never by name.
func TestDialSOCKS5GlobalBlockRules(t *testing.T) {
	gateOff := WithTargetScope(context.Background(), TargetScope{TaskID: "7", Enabled: func() bool { return false }})
	for name, ctx := range map[string]context.Context{"no scope": context.Background(), "gate off": gateOff} {
		for _, tc := range socksBlocked {
			g, rec := socksGate(t)
			_, err := g.ic.DialSOCKS5(ctx, "tcp", tc.host+":443")
			if code, ok := IsTargetBlocked(err); !ok || code != TargetRuleBlocked {
				t.Errorf("%s, %s: %v, want %s", name, tc.host, err, TargetRuleBlocked)
			}
			if n := g.res.total(); n != tc.lookups || len(rec.calls()) != 0 {
				t.Errorf("%s, %s: %d lookups, dialled %v; want %d lookups and no dial", name, tc.host, n, rec.calls(), tc.lookups)
			}
		}
	}
	g, rec := socksGate(t)
	srv, _, port := pinnedServer(t, "socks")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	conn, err := g.ic.DialSOCKS5(context.Background(), "tcp", "app.example.com:"+port)
	if err != nil {
		t.Fatalf("allowed name: %v", err)
	}
	conn.Close()
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port}) {
		t.Fatalf("dialled %v, want the checked address only", got)
	}
}

// DialSOCKS5 fails closed when it cannot decide (an unreadable address,
// network or rule list, a failed lookup, no address of the asked family) and
// dials nothing. A nil interceptor, or one without a store, dials as received.
func TestDialSOCKS5FailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		setup         func(g *gateFixture)
		network, addr string
		code          string // "" = any error that is not a dial
	}{
		{"address", nil, "tcp", "app.example.com", TargetGateUnavailable},
		{"network", nil, "udp", "app.example.com:443", TargetGateUnavailable},
		{"range", nil, "tcp", "10.0.0.0/8:443", TargetGateUnavailable},
		{"rules", func(g *gateFixture) { g.store.fail["BlockRules"] = errors.New("down") }, "tcp", "app.example.com:443", TargetGateUnavailable},
		{"lookup", nil, "tcp", "gone.example:443", ""},
		{"no IPv4 for tcp4", nil, "tcp4", "v6only.example:443", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, rec := socksGate(t)
			if tc.setup != nil {
				tc.setup(g)
			}
			_, err := g.ic.DialSOCKS5(context.Background(), tc.network, tc.addr)
			if err == nil {
				t.Fatal("dial succeeded")
			}
			if code, _ := IsTargetBlocked(err); tc.code != "" && code != tc.code {
				t.Fatalf("dial: %v, want %s", err, tc.code)
			}
			if got := rec.calls(); len(got) != 0 {
				t.Fatalf("dialled %v", got)
			}
		})
	}

	srv, _, _ := pinnedServer(t, "raw")
	addr := srv.Listener.Addr().String()
	conn, err := (*Interceptor)(nil).DialSOCKS5(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("nil interceptor: %v", err)
	}
	conn.Close()
	g, rec := socksGate(t)
	g.ic.targets = nil
	if conn, err = g.ic.DialSOCKS5(context.Background(), "tcp", addr); err != nil {
		t.Fatalf("no store: %v", err)
	}
	conn.Close()
	if got := rec.calls(); !slices.Equal(got, []string{addr}) || g.res.total() != 0 {
		t.Fatalf("dialled %v after %d lookups, want the address as received", got, g.res.total())
	}
}

// With an enabled scope DialSOCKS5 is the pinned dial of the gate: a pinned
// name is dialled at its checked address, a block rule wins over a pin, and
// both decisions are logged as socks5 calls.
func TestDialSOCKS5ScopedUsesTheGate(t *testing.T) {
	g, rec := socksGate(t)
	srv, _, port := pinnedServer(t, "pinned")
	rec.route("203.0.113.7:"+port, srv.Listener.Addr().String())
	g.pin("app.example.com", atoiPort(t, port), "203.0.113.7")
	g.pin("mixed.example", 443, "203.0.113.7", "198.51.100.9")
	conn, err := g.ic.DialSOCKS5(g.ctx(), "tcp", "app.example.com:"+port)
	if err != nil {
		t.Fatalf("pinned: %v", err)
	}
	conn.Close()
	if _, err := g.ic.DialSOCKS5(g.ctx(), "tcp", "mixed.example:443"); err == nil || !strings.Contains(err.Error(), TargetRuleBlocked) {
		t.Fatalf("blocked under a pin: %v", err)
	}
	if got := rec.calls(); !slices.Equal(got, []string{"203.0.113.7:" + port}) {
		t.Fatalf("dialled %v", got)
	}
	if got := g.store.outcomes(); !slices.Equal(got, []string{"allowed/pin_match", "denied/rule_blocked"}) || g.store.logged[1].ToolName != "socks5" {
		t.Fatalf("rows %v (tool %q)", got, g.store.logged[len(g.store.logged)-1].ToolName)
	}
}

// ResolveUDP4 applies the same global block rules to a datagram and returns
// the first IPv4 address it checked; a target with no IPv4 address, a failed
// lookup or an unreadable rule list returns none. A nil interceptor, or one
// without a store, resolves as before.
func TestResolveUDP4GlobalBlockRules(t *testing.T) {
	for _, tc := range socksBlocked {
		g, _ := socksGate(t)
		got, err := g.ic.ResolveUDP4(context.Background(), tc.host+":53")
		if code, ok := IsTargetBlocked(err); !ok || code != TargetRuleBlocked || got != nil {
			t.Errorf("%s: %v %v, want %s", tc.host, got, err, TargetRuleBlocked)
		}
		if n := g.res.total(); n != tc.lookups {
			t.Errorf("%s: %d lookups, want %d", tc.host, n, tc.lookups)
		}
	}
	g, _ := socksGate(t)
	for addr, want := range map[string]string{
		"dual.example:53":  "203.0.113.7:53",
		"203.0.113.7:53":   "203.0.113.7:53",
		"2130706433:53":    "127.0.0.1:53",
		"app.example.com.": "",
	} {
		got, err := g.ic.ResolveUDP4(context.Background(), addr)
		if want == "" {
			if code, _ := IsTargetBlocked(err); code != TargetGateUnavailable {
				t.Errorf("%s: %v %v, want %s", addr, got, err, TargetGateUnavailable)
			}
			continue
		}
		if err != nil || got.String() != want {
			t.Errorf("%s: %v %v, want %s", addr, got, err, want)
		}
	}
	for _, addr := range []string{"v6only.example:53", "[2001:db8::1]:53", "gone.example:53"} {
		if got, err := g.ic.ResolveUDP4(context.Background(), addr); err == nil {
			t.Errorf("%s: %v, want no address", addr, got)
		}
	}
	g.store.fail["BlockRules"] = errors.New("down")
	if _, err := g.ic.ResolveUDP4(context.Background(), "203.0.113.7:53"); !strings.Contains(fmt.Sprint(err), TargetGateUnavailable) {
		t.Errorf("unreadable rules: %v", err)
	}

	got, err := (*Interceptor)(nil).ResolveUDP4(context.Background(), "192.0.2.1:53")
	if err != nil || got.String() != "192.0.2.1:53" {
		t.Errorf("nil interceptor: %v %v", got, err)
	}
	g, _ = socksGate(t)
	g.ic.targets = nil
	if got, err := g.ic.ResolveUDP4(context.Background(), "192.0.2.1:53"); err != nil || got.String() != "192.0.2.1:53" || g.res.total() != 0 {
		t.Errorf("no store: %v %v", got, err)
	}
}

// PinnedUDP4Resolver decides like PinnedDialer: a scoped client without a
// scope, or a gated scope without an interceptor, fails closed. With the gate
// off the interceptor's global block rules still apply.
func TestPinnedUDP4ResolverGate(t *testing.T) {
	g, _ := socksGate(t)
	resolve := PinnedUDP4Resolver("socks5-udp", true)
	bg := context.Background()
	if _, err := resolve(bg, "192.0.2.1:53"); !strings.Contains(fmt.Sprint(err), TargetGateUnavailable) {
		t.Errorf("scoped client without a scope: %v", err)
	}
	if got, err := PinnedUDP4Resolver("socks5-udp", false)(bg, "192.0.2.1:53"); err != nil || got.String() != "192.0.2.1:53" {
		t.Errorf("unscoped client: %v %v", got, err)
	}
	off := TargetScope{TaskID: "7", Enabled: func() bool { return false }, Interceptor: g.ic}
	if _, err := resolve(WithTargetScope(bg, off), "203.0.113.66:53"); !strings.Contains(fmt.Sprint(err), TargetRuleBlocked) {
		t.Errorf("gate off: %v, want the global block rule", err)
	}
	off.Interceptor = nil
	if got, err := resolve(WithTargetScope(bg, off), "192.0.2.1:53"); err != nil || got.String() != "192.0.2.1:53" {
		t.Errorf("gate off without an interceptor: %v %v", got, err)
	}
	on := g.scope
	on.Interceptor = nil
	if _, err := resolve(WithTargetScope(bg, on), "192.0.2.1:53"); !strings.Contains(fmt.Sprint(err), TargetGateUnavailable) {
		t.Errorf("gate on without an interceptor: %v", err)
	}
}

// With the gate on a datagram is checked like a connection: a pinned name
// resolves to its checked IPv4 address and a derived exemption as written; a
// block rule, a failed lookup, an unreadable address or a pinned IPv6-only
// target returns no address. Each decision is a socks5-udp row.
func TestPinnedUDP4ResolverScoped(t *testing.T) {
	g, _ := socksGate(t)
	g.pin("dual.example", 53, "2001:db8::1", "203.0.113.7")
	g.pin("mixed.example", 0, "203.0.113.7", "198.51.100.9")
	g.pin("gone.example", 53, "203.0.113.8")
	g.pin("2001:db8::5", 53, "2001:db8::5")
	g.ic.SetDerivedExemptions(func() []string { return []string{"http://192.0.2.10:5353"} })
	resolve := PinnedUDP4Resolver("socks5-udp", true)
	for addr, want := range map[string]string{"dual.example:53": "203.0.113.7:53", "192.0.2.10:5353": "192.0.2.10:5353"} {
		if got, err := resolve(g.ctx(), addr); err != nil || got.String() != want {
			t.Errorf("%s: %v %v, want %s", addr, got, err, want)
		}
	}
	for _, tc := range []struct{ addr, code string }{
		{"mixed.example:53", TargetRuleBlocked},
		{"gone.example:53", TargetResolveFailed},
		{"dual.example", TargetGateUnavailable},
		{"[2001:db8::5]:53", ""},
	} {
		got, err := resolve(g.ctx(), tc.addr)
		code, _ := IsTargetBlocked(err)
		if err == nil || got != nil || code != tc.code {
			t.Errorf("%s: %v %v, want no address and code %q", tc.addr, got, err, tc.code)
		}
	}
	want := []string{"allowed/pin_match", "allowed/exempt", "denied/rule_blocked", "denied/resolve_failed", "denied/gate_unavailable", "allowed/pin_match"}
	got := g.store.outcomes()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("rows %v, want %v", got, want)
	}
	for _, r := range g.store.logged {
		if r.ToolName != "socks5-udp" {
			t.Fatalf("row of tool %q, want socks5-udp", r.ToolName)
		}
	}
}

// resolvePlainUDP4 accepts an IPv4 destination (also IPv4-mapped) and refuses
// an IPv6 one, a missing port and a port outside 1-65535.
func TestResolvePlainUDP4(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.1:53":          "192.0.2.1:53",
		"[::ffff:192.0.2.1]:53": "192.0.2.1:53",
	} {
		if got, err := resolvePlainUDP4(context.Background(), addr); err != nil || got.String() != want {
			t.Errorf("%s: %v %v, want %s", addr, got, err, want)
		}
	}
	for _, addr := range []string{"[2001:db8::1]:53", "192.0.2.1", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:domain"} {
		if got, err := resolvePlainUDP4(context.Background(), addr); err == nil {
			t.Errorf("%s: %v, want an error", addr, got)
		}
	}
}
