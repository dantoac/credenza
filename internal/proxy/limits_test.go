// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
)

// fakeConn is a net.Conn with a chosen remote address that records Close.
type fakeConn struct {
	net.Conn
	remote net.Addr
	mu     sync.Mutex
	closed int
}

func newFakeConn(addr string) *fakeConn {
	c, _ := net.Pipe()
	return &fakeConn{Conn: c, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))}
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }

func (c *fakeConn) Close() error {
	c.mu.Lock()
	c.closed++
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *fakeConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed > 0
}

// fakeListener hands out the conns sent on its channel.
type fakeListener struct{ conns chan net.Conn }

func (l *fakeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *fakeListener) Close() error   { return nil }
func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestProxyListenerConnLimits(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	errLog := &lockedBuffer{}
	p := New(Config{
		ErrorLog:       log.New(errLog, "", 0),
		Now:            clock.Now,
		MaxConns:       4,
		MaxUnauth:      3,
		MaxUnauthPerIP: 2,
	})
	inner := &fakeListener{conns: make(chan net.Conn, 16)}
	ln := p.limits(inner)
	// One goroutine accepts, in order, like a server's accept loop.
	accepted := make(chan net.Conn)
	acceptDone := make(chan error, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				acceptDone <- err
				return
			}
			accepted <- c
		}
	}()
	push := func(addr string) *fakeConn {
		c := newFakeConn(addr)
		inner.conns <- c
		return c
	}
	accept := func(addr string) *limitConn {
		t.Helper()
		want := push(addr)
		select {
		case got := <-accepted:
			if got.RemoteAddr() != want.remote {
				t.Fatalf("Accept returned %v, want %v", got.RemoteAddr(), want.remote)
			}
			return got.(*limitConn)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s not accepted", addr)
		}
		return nil
	}
	refuse := func(addr string) {
		t.Helper()
		c := push(addr)
		deadline := time.Now().Add(2 * time.Second)
		for !c.isClosed() {
			if time.Now().After(deadline) {
				t.Fatalf("%s was not closed at accept", addr)
			}
			time.Sleep(time.Millisecond)
		}
	}
	la1 := accept("192.0.2.10:1001")
	la2 := accept("192.0.2.10:1002")
	refuse("[::ffff:192.0.2.10]:1003") // third unauthenticated from one address
	lb1 := accept("192.0.2.20:1001")
	refuse("192.0.2.30:1001") // over MaxUnauth
	// Authenticating moves a1 out of the unauthenticated quota.
	if p.conns.promote(la1, "laptop", 1) != promoted {
		t.Fatal("promote a1")
	}
	if got := p.conns.promote(la2, "laptop", 1); got != quotaFull {
		t.Fatalf("promote a2 over laptop's quota of 1 = %v, want quotaFull", got)
	}
	accept("192.0.2.30:1002")
	refuse("192.0.2.40:1001") // over MaxConns
	la1.Close()
	la1.Close() // a second Close must not free a second slot
	if !la1.Conn.(*fakeConn).isClosed() {
		t.Error("Close of the accepted conn did not reach the inner conn")
	}
	refuse("192.0.2.40:1002") // a1 was authenticated: MaxUnauth is still full
	lb1.Close()
	accept("192.0.2.40:1003")
	// The slot a1 left in laptop's quota is free again.
	if p.conns.promote(la2, "laptop", 1) != promoted {
		t.Fatal("promote a2 after a1 closed")
	}
	p.CloseClient("worker-1")
	if la2.Conn.(*fakeConn).isClosed() {
		t.Fatal("CloseClient of another client closed a2")
	}
	p.CloseClient("laptop")
	if !la2.Conn.(*fakeConn).isClosed() {
		t.Fatal("CloseClient did not close a2")
	}
	clock.Advance(61 * time.Second)
	accept("192.0.2.30:1003")
	refuse("192.0.2.30:1004") // third unauthenticated from .30, reported after the minute
	close(inner.conns)
	if err := <-acceptDone; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after the inner listener closed: %v", err)
	}
	var lines []string
	for line := range strings.SplitSeq(errLog.String(), "\n") {
		if strings.Contains(line, "unaudited denials") {
			lines = append(lines, line)
		}
	}
	want := []string{
		"1 unaudited denials (client 0, not-connect 0, conn-limit 1, rate-limited 0, tls-handshake 0)",
		"4 unaudited denials (client 0, not-connect 0, conn-limit 4, rate-limited 0, tls-handshake 0)",
	}
	if len(lines) != len(want) {
		t.Fatalf("ErrorLog lines %q", lines)
	}
	for i := range want {
		if !strings.Contains(lines[i], want[i]) {
			t.Errorf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

// TestProxyUnauthLifetime: a connection that does not authenticate in
// time is closed; an authenticated one is left open.
func TestProxyUnauthLifetime(t *testing.T) {
	p := New(Config{ErrorLog: log.New(io.Discard, "", 0)})
	p.conns.setLifetime(50 * time.Millisecond)
	inner := &fakeListener{conns: make(chan net.Conn, 2)}
	ln := p.limits(inner)
	idle, authed := newFakeConn("192.0.2.10:1"), newFakeConn("192.0.2.10:2")
	inner.conns <- idle
	inner.conns <- authed
	if _, err := ln.Accept(); err != nil {
		t.Fatal(err)
	}
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if p.conns.promote(c.(*limitConn), "laptop", 1) != promoted {
		t.Fatal("promote")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !idle.isClosed() {
		if time.Now().After(deadline) {
			t.Fatal("unauthenticated connection still open")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if authed.isClosed() {
		t.Fatal("authenticated connection closed by the unauthenticated lifetime")
	}
}

func TestProxyListenerDefaults(t *testing.T) {
	p := New(Config{ErrorLog: log.New(io.Discard, "", 0)})
	c := p.cfg
	if c.MaxConns != 256 || c.MaxUnauth != 64 || c.MaxUnauthPerIP != 8 || c.DefaultClientConns != 32 ||
		c.DenyBurst != 200 || p.limiter.rate != 1 || p.conns.lifetime != 30*time.Second {
		t.Errorf("defaults MaxConns %d MaxUnauth %d MaxUnauthPerIP %d DefaultClientConns %d DenyBurst %d rate %v lifetime %v",
			c.MaxConns, c.MaxUnauth, c.MaxUnauthPerIP, c.DefaultClientConns, c.DenyBurst, p.limiter.rate, p.conns.lifetime)
	}
}

// TestUnauthLimitPerIP: the ninth connection from one address that sends
// nothing, not even a TLS ClientHello, is closed; the first eight stay
// open: a TLS handshake not done counts against the unauthenticated
// limits.
func TestUnauthLimitPerIP(t *testing.T) {
	h := newHarness(t)
	var conns []net.Conn
	for range 9 {
		c, err := net.Dial("tcp", h.broker.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	ninth := conns[8]
	ninth.SetReadDeadline(time.Now().Add(2 * time.Second))
	if b, err := io.ReadAll(ninth); len(b) != 0 || err != nil {
		t.Fatalf("ninth connection: read %q, %v; want closed with no answer", b, err)
	}
	conns[0].SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var ne net.Error
	if _, err := conns[0].Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("first connection: %v, want it still open", err)
	}
	conns[0].SetReadDeadline(time.Time{})
	// An authenticated connection leaves the quota: a new one gets in.
	first := tls.Client(conns[0], &tls.Config{ServerName: proxyHost, RootCAs: h.proxyPool})
	io.WriteString(first, withProxyAuth(h, "CONNECT repo.example.com:443 HTTP/1.1\r\nHost: repo.example.com:443\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(first), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT on the first connection: %v %v", resp, err)
	}
	if _, _, resp := h.rawConnect("repo.example.com:443", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT after a slot freed: status %d", resp.StatusCode)
	}
}

// TestPerClientConnLimit: with MaxConns 2, laptop's third CONNECT gets an
// audited 429 and worker-1 still gets in.
func TestPerClientConnLimit(t *testing.T) {
	h := newHarness(t)
	h.setClient("laptop", func(c *client.Client) { c.MaxConns = 2 })
	h.mintFor("laptop", "worker-1")
	for i := range 2 {
		if _, _, resp := h.rawConnect("repo.example.com:443", ""); resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT %d: status %d", i+1, resp.StatusCode)
		}
	}
	_, br, resp := h.rawConnect("repo.example.com:443", "")
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusTooManyRequests || string(body) != "credenza: denied (conn-limit)\n" || !resp.Close {
		t.Fatalf("third CONNECT: status %d body %q close %v, want 429 conn-limit and close", resp.StatusCode, body, resp.Close)
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Errorf("read after the 429: %v, want EOF", err)
	}
	if e := h.lastAudit(); e.Reason != "conn-limit" || e.Decision != "deny" || e.Client != "laptop" {
		t.Errorf("audit %+v", e)
	}
	if _, _, resp := h.rawConnectAs("worker-1", "repo.example.com:443", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("worker-1 CONNECT: status %d", resp.StatusCode)
	}
}

// TestHostAllowedForPresenter: the CONNECT host must be in a token the
// client may present, not just in any live token.
func TestHostAllowedForPresenter(t *testing.T) {
	h := newHarness(t)
	h.tokens.RevokeOwner("laptop")
	h.mint("worker-1") // worker-1 alone presents it
	if _, _, resp := h.rawConnect("repo.example.com:443", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("laptop CONNECT: status %d, want 403", resp.StatusCode)
	}
	if e := h.lastAudit(); e.Reason != "host" || e.Client != "laptop" {
		t.Errorf("audit %+v", e)
	}
	if _, _, resp := h.rawConnectAs("worker-1", "repo.example.com:443", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("worker-1 CONNECT: status %d, want 200", resp.StatusCode)
	}
}

func TestDenyLimiter(t *testing.T) {
	t0 := time.Now()
	l := newDenyLimiter(20, 3)
	allow := func(key string, at time.Time) bool {
		ok, _ := l.allow(key, at)
		return ok
	}
	for i := range 3 {
		if !allow("a", t0) {
			t.Fatalf("deny %d of the burst refused", i)
		}
	}
	if ok, first := l.allow("a", t0); ok || !first {
		t.Fatalf("first deny beyond the burst: ok %v first %v, want false true", ok, first)
	}
	if ok, first := l.allow("a", t0); ok || first {
		t.Fatalf("second deny beyond the burst: ok %v first %v, want false false", ok, first)
	}
	if !allow("b", t0) {
		t.Fatal("another client shares the bucket")
	}
	if !allow("a", t0.Add(50*time.Millisecond)) {
		t.Fatal("50ms at 20/s must refill one")
	}
	// Not refilled to the burst: the episode goes on, no new first.
	if ok, first := l.allow("a", t0.Add(50*time.Millisecond)); ok || first {
		t.Fatalf("refusal in the same episode: ok %v first %v", ok, first)
	}
	// A long pause refills to the burst, not beyond, and ends the episode.
	later := t0.Add(time.Hour)
	for i := range 3 {
		if !allow("a", later) {
			t.Fatalf("deny %d after the pause refused", i)
		}
	}
	if ok, first := l.allow("a", later); ok || !first {
		t.Fatalf("refusal after the pause: ok %v first %v, want false true", ok, first)
	}
	// A clock stepped back does not refill.
	if allow("a", t0) {
		t.Fatal("clock stepped back refilled the bucket")
	}
}

func TestDenyLimiterForgetsFullBuckets(t *testing.T) {
	t0 := time.Now()
	l := newDenyLimiter(20, 3)
	for i := range maxDenyBuckets + 10 {
		l.allow(fmt.Sprintf("10.0.%d.%d", i/256, i%256), t0)
	}
	l.allow("x", t0.Add(time.Hour))
	if n := len(l.buckets); n > maxDenyBuckets {
		t.Fatalf("limiter keeps %d buckets, want at most %d", n, maxDenyBuckets)
	}
}

// TestProxyAuditedDeniesRateLimited: audited denies beyond the client's
// burst are answered as usual but counted, not audited.
func TestProxyAuditedDeniesRateLimited(t *testing.T) {
	h := newHarness(t, func(cfg *Config) { cfg.DenyBurst = 3 })
	noToken := func() {
		t.Helper()
		resp, _ := h.do(newRequest(t, "GET", "https://repo.example.com/repos/example/app/pulls", ""))
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status %d, want 401", resp.StatusCode)
		}
	}
	for range 5 {
		noToken()
	}
	// The burst, then one rate-limited line that marks the episode.
	events := h.auditEvents()
	if len(events) != 4 {
		t.Fatalf("audit has %d events, want 4 (the burst and one rate-limited)", len(events))
	}
	if e := events[3]; e.Reason != "rate-limited" || e.Decision != "deny" || e.Addr == "" || e.Host != "repo.example.com" {
		t.Fatalf("episode event %+v", e)
	}
	h.clock.Advance(time.Second)
	noToken()
	if n := len(h.auditEvents()); n != 5 {
		t.Fatalf("audit has %d events after a refill, want 5", n)
	}
	h.clock.Advance(61 * time.Second)
	_, _, resp := h.rawConnect("repo.example.com:80", "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
	if n := len(h.auditEvents()); n != 6 {
		t.Fatalf("audit has %d events, want 6 (the port deny after a full refill)", n)
	}
	conn, err := h.dialBroker()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET http://repo.example.com/ HTTP/1.1\r\nHost: repo.example.com\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("not-connect: %v", err)
	}
	// The episode's first deny is audited, so only the 5th is counted.
	lines := h.unauditedLines()
	want := []string{
		"1 unaudited denials (client 0, not-connect 0, conn-limit 0, rate-limited 1, tls-handshake 0)",
		"1 unaudited denials (client 0, not-connect 1, conn-limit 0, rate-limited 0, tls-handshake 0)",
	}
	if len(lines) != len(want) {
		t.Fatalf("ErrorLog lines %q", lines)
	}
	for i := range want {
		if !strings.Contains(lines[i], want[i]) {
			t.Errorf("line %d = %q, want %q", i, lines[i], want[i])
		}
	}
}

// TestProxyClosesTunnelAfterDenies: the 20th denied request on one
// tunnel is answered with Connection: close and the tunnel ends.
func TestProxyClosesTunnelAfterDenies(t *testing.T) {
	h := newHarness(t)
	tc, err := h.tunnel("repo.example.com", "repo.example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	br := bufio.NewReader(tc)
	for i := 1; i <= maxTunnelDenies; i++ {
		io.WriteString(tc, "GET /repos/example/app/pulls HTTP/1.1\r\nHost: repo.example.com\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
		if resp.Close != (i == maxTunnelDenies) {
			t.Fatalf("request %d: Connection close %v", i, resp.Close)
		}
	}
	tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("read after the last deny: %v, want EOF", err)
	}
	if maxTunnelDenies != 20 {
		t.Errorf("maxTunnelDenies = %d, want 20", maxTunnelDenies)
	}
}

// streamUntilCut mints a token of owner presented by laptop with ttl,
// starts a streamed response and returns once the first event arrived; the
// returned channel yields the error that ended the client's body read.
func streamUntilCut(t *testing.T, h *harness, owner string, ttl time.Duration) (<-chan error, <-chan struct{}) {
	t.Helper()
	var grants []policy.Grant
	for _, g := range h.grants {
		g.TTL = ttl
		grants = append(grants, g)
	}
	// The registry's clock was frozen at harness setup: bring it to now so
	// the TTL counts from here.
	h.clock.Advance(time.Since(h.clock.Now()))
	_, _, issued, err := h.tokens.Mint(mintSpec(owner, grants, "laptop"))
	if err != nil {
		t.Fatal(err)
	}
	var tok string
	for _, is := range issued {
		if is.Env == "CLAUDE_CODE_OAUTH_TOKEN" {
			tok = is.Token
		}
	}
	upstreamDone := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		defer close(upstreamDone)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: ping\n\n")
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	resp, err := h.client.Do(newRequest(t, "POST", "https://llm.example.com/v1/messages", "Bearer "+tok))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "event: ping\n" {
		t.Fatalf("first line %q, %v", line, err)
	}
	ended := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, br)
		ended <- err
	}()
	return ended, upstreamDone
}

func waitCut(t *testing.T, ended <-chan error, upstreamDone <-chan struct{}) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("stream still open")
	}
	select {
	case <-upstreamDone:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream request not cancelled")
	}
}

// syncClock brings the registry's frozen clock to the real time.
func syncClock(h *harness) {
	h.clock.Advance(time.Since(h.clock.Now()))
}

// stillOpen fails when the stream ends within d.
func stillOpen(t *testing.T, ended <-chan error, d time.Duration, when string) {
	t.Helper()
	select {
	case err := <-ended:
		t.Fatalf("stream ended %s: %v", when, err)
	case <-time.After(d):
	}
}

// TestProxyCutsStreamAtExpiry: without a renew, an allowed request holds
// its decision until the token expires, and the expired token is dropped
// by the registry's Prune, which serve runs every pruneEvery. The cut
// comes from that Prune, not from a deadline fixed at request start.
func TestProxyCutsStreamAtExpiry(t *testing.T) {
	h := newHarness(t)
	const ttl = time.Second
	ended, upstreamDone := streamUntilCut(t, h, "worker-1", ttl)
	minted := h.clock.Now() // frozen since the mint
	stillOpen(t, ended, 300*time.Millisecond, "before the token expired")
	syncClock(h)
	if n := h.tokens.Prune(); n != 0 {
		t.Fatalf("Prune before expiry dropped %d tokens", n)
	}
	// Past the expiry and no Prune yet: the stream is still open.
	time.Sleep(time.Until(minted.Add(ttl + 100*time.Millisecond)))
	stillOpen(t, ended, 100*time.Millisecond, "at expiry before a Prune")
	syncClock(h)
	if n := h.tokens.Prune(); n != len(h.grants) {
		t.Fatalf("Prune after expiry dropped %d tokens, want %d", n, len(h.grants))
	}
	waitCut(t, ended, upstreamDone)
}

// TestRenewExtendsStream: a stream that crosses the token's first expiry
// survives when the lease was renewed before it, and is cut on revoke.
func TestRenewExtendsStream(t *testing.T) {
	h := newHarness(t)
	const ttl = time.Second
	ended, upstreamDone := streamUntilCut(t, h, "worker-1", ttl)
	minted := h.clock.Now() // frozen since the mint
	syncClock(h)
	leases := h.tokens.Leases("worker-1")
	if len(leases) != 1 {
		t.Fatalf("Leases(T2) = %+v, want one", leases)
	}
	if _, err := h.tokens.Renew(leases[0].Lease, "worker-1", h.grants, mintSpec("worker-1", h.grants).Bindings, 24*time.Hour); err != nil {
		t.Fatalf("Renew = %v", err)
	}
	stillOpen(t, ended, time.Until(minted.Add(ttl+300*time.Millisecond)), "after the first expiry despite the renew")
	syncClock(h)
	if n := h.tokens.Prune(); n != 0 {
		t.Fatalf("Prune after renew dropped %d tokens", n)
	}
	stillOpen(t, ended, 100*time.Millisecond, "after a Prune of a renewed token")
	h.tokens.RevokeOwner("worker-1")
	waitCut(t, ended, upstreamDone)
}

// TestProxyCutsStreamOnRevoke: revoke ends the task's requests in flight.
func TestProxyCutsStreamOnRevoke(t *testing.T) {
	h := newHarness(t)
	ended, upstreamDone := streamUntilCut(t, h, "worker-1", time.Hour)
	select {
	case err := <-ended:
		t.Fatalf("stream ended before revoke: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	h.tokens.RevokeOwner("worker-1")
	waitCut(t, ended, upstreamDone)
}

// TestAuditLimiterKey: audited denies are limited per client name once
// authenticated and per address before, in separate key spaces, so a
// client named like an address does not share that address's bucket.
func TestAuditLimiterKey(t *testing.T) {
	cases := []struct {
		ev   audit.Event
		want string
	}{
		{audit.Event{Client: "laptop", Addr: "192.0.2.7"}, "client:laptop"},
		{audit.Event{Client: "192.0.2.7", Addr: "198.51.100.1"}, "client:192.0.2.7"},
		{audit.Event{Addr: "192.0.2.7"}, "addr:192.0.2.7"},
	}
	for _, c := range cases {
		if got := limiterKey(c.ev); got != c.want {
			t.Errorf("limiterKey(%+v) = %q, want %q", c.ev, got, c.want)
		}
	}
}

// TestUnauthPerIPv6Prefix: unauthenticated connections are counted per
// address for IPv4 and per /64 for IPv6.
func TestUnauthPerIPv6Prefix(t *testing.T) {
	tab := newConnTable()
	cfg := Config{MaxConns: 10, MaxUnauth: 10, MaxUnauthPerIP: 1}
	steps := []struct {
		addr string
		want bool
	}{
		{"2001:db8::1", true},
		{"2001:db8::2", false}, // same /64
		{"2001:db8:0:1::1", true},
		{"192.0.2.1", true},
		{"192.0.2.2", true},
	}
	for _, s := range steps {
		if got := tab.acquire(netip.MustParseAddr(s.addr), cfg); got != s.want {
			t.Errorf("acquire(%s) = %v, want %v", s.addr, got, s.want)
		}
	}
}

// TestPromoteRefusesGoneConn: a connection the lifetime expired or that
// closed is never promoted, and the refusal says so (not quotaFull).
func TestPromoteRefusesGoneConn(t *testing.T) {
	p := New(Config{ErrorLog: log.New(io.Discard, "", 0)})
	inner := &fakeListener{conns: make(chan net.Conn, 3)}
	ln := p.limits(inner)
	next := func(addr string) *limitConn {
		t.Helper()
		inner.conns <- newFakeConn(addr)
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c.(*limitConn)
	}
	expired := next("192.0.2.10:1")
	if !p.conns.expire(expired) {
		t.Fatal("expire of an unauthenticated connection = false")
	}
	if got := p.conns.promote(expired, "laptop", 1); got != connGone {
		t.Errorf("promote of an expired connection = %v, want connGone", got)
	}
	closed := next("192.0.2.10:2")
	closed.Close()
	if got := p.conns.promote(closed, "laptop", 1); got != connGone {
		t.Errorf("promote of a closed connection = %v, want connGone", got)
	}
	authed := next("192.0.2.10:3")
	if p.conns.promote(authed, "laptop", 1) != promoted {
		t.Fatal("promote")
	}
	if p.conns.expire(authed) {
		t.Error("expire of an authenticated connection = true")
	}
}
