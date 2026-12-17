// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/token"
)

// Passing fixtures must be outside the documentation ranges because the
// filter rejects those ranges. The fake dialers never connect to these IPs.
var (
	testPublicV4 = netip.AddrFrom4([4]byte{192, 0, 1, 1})
	testPublicV6 = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb9, 15: 1})
)

func enableDirect(h *harness) {
	h.setClient("laptop", func(c *client.Client) { c.Direct = true })
}

func TestDirectTunnelsOpaque(t *testing.T) {
	upstream, peer := net.Pipe()
	t.Cleanup(func() {
		upstream.Close()
		peer.Close()
	})
	wantAddr := netip.AddrPortFrom(testPublicV4, 443)
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host != "example.com" {
				t.Errorf("resolve host = %q, want example.com", host)
			}
			return []netip.Addr{
				netip.MustParseAddr("192.0.2.10"),
				netip.AddrFrom16(testPublicV4.As16()),
				testPublicV4.Next(),
			}, nil
		}
		cfg.DialDirect = func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
			if addr != wantAddr {
				t.Errorf("dial address = %s, want %s", addr, wantAddr)
			}
			return upstream, nil
		}
	})
	enableDirect(h)

	// Send opaque bytes with the CONNECT so they may already be buffered
	// by the HTTP server when the proxy starts the tunnel.
	const payload = "\x00\x01EXAMPLE-NOT-A-SECRET\xff"
	conn, err := h.dialBroker()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	conn.SetDeadline(deadline)
	peer.SetDeadline(deadline)
	if _, err := fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n%s\r\n%s",
		h.proxyAuthLine("laptop"), payload); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d, want 200", resp.StatusCode)
	}
	wantSource := conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().String()
	if e := h.lastAudit(); e.Event != "direct" || e.Decision != "allow" ||
		e.Client != "laptop" || e.Host != "example.com" || e.Addr != wantSource || e.Reason != "target="+wantAddr.String() {
		t.Errorf("CONNECT audit = %+v, want direct allow from %s to %s", e, wantSource, wantAddr)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(peer, buf); err != nil || string(buf) != payload {
		t.Fatalf("upstream read = %q, %v, want opaque bytes", buf, err)
	}
	if _, err := peer.Write(buf); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != payload {
		t.Fatalf("client read = %q, %v, want echoed bytes", buf, err)
	}
	if got := h.hitCount(); got != 0 {
		t.Errorf("intercepted upstream requests = %d, want 0", got)
	}
}

func TestDirectRefusesPrivate(t *testing.T) {
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.0.0.10"), netip.MustParseAddr("192.0.2.10")}, nil
		}
		cfg.DialDirect = func(context.Context, netip.AddrPort) (net.Conn, error) {
			t.Error("dial called for non-public addresses")
			return nil, io.ErrUnexpectedEOF
		}
	})
	enableDirect(h)
	wantConnectDenied(h, "example.com:443", "direct-addr", http.StatusForbidden)
}

func TestDirectOffByDefault(t *testing.T) {
	h := newHarness(t, forbidDirectIO(t))
	wantConnectDenied(h, "example.com:443", "host", http.StatusForbidden)
}

func TestDirectRefusesNon443(t *testing.T) {
	h := newHarness(t, forbidDirectIO(t))
	enableDirect(h)
	wantConnectDenied(h, "example.com:80", "host", http.StatusForbidden)
}

func TestDirectRefusesTokenHostOnNon443(t *testing.T) {
	h := newHarness(t, forbidDirectIO(t))
	enableDirect(h)
	h.mintBound(policy.Binding{Header: "Authorization"})
	wantConnectDenied(h, "api.example.com:80", "host", http.StatusForbidden)
}

func TestDirectRefusesLiteralIP(t *testing.T) {
	h := newHarness(t, forbidDirectIO(t))
	enableDirect(h)
	wantConnectDenied(h, "192.0.2.10:443", "port", http.StatusForbidden)
	wantConnectDenied(h, "[2001:db8::1]:443", "port", http.StatusForbidden)
}

func TestDirectResolverError(t *testing.T) {
	h := newHarness(t, forbidDirectIO(t), func(cfg *Config) {
		cfg.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{testPublicV4}, fmt.Errorf("EXAMPLE-NOT-A-SECRET")
		}
	})
	enableDirect(h)
	wantConnectDenied(h, "example.com:443", "direct-dns", http.StatusBadGateway)
	if got := h.errLog.String(); got != "credenza: proxy: direct DNS lookup failed for example.com\n" {
		t.Errorf("ErrorLog = %q, want one fixed DNS error with the host", got)
	}
}

func TestDirectDialFallback(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{
		{name: "second address succeeds"},
		{name: "all addresses fail", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream, peer := net.Pipe()
			defer upstream.Close()
			defer peer.Close()
			resolveCalls := make(chan struct{}, 2)
			attempts := make(chan netip.AddrPort, 4)
			wantFirst := netip.AddrPortFrom(testPublicV4, 443)
			wantSecond := netip.AddrPortFrom(testPublicV6, 443)
			h := newHarness(t, func(cfg *Config) {
				cfg.Resolver = func(context.Context, string) ([]netip.Addr, error) {
					resolveCalls <- struct{}{}
					return []netip.Addr{
						netip.MustParseAddr("192.0.2.10"),
						netip.AddrFrom16(testPublicV4.As16()),
						netip.MustParseAddr("10.0.0.10"),
						testPublicV6.WithZone("example.com"),
					}, nil
				}
				cfg.DialDirect = func(_ context.Context, addr netip.AddrPort) (net.Conn, error) {
					attempts <- addr
					if !tc.fail && addr == wantSecond {
						return upstream, nil
					}
					return nil, io.ErrUnexpectedEOF
				}
			})
			enableDirect(h)

			if tc.fail {
				wantConnectDenied(h, "example.com:443", "direct-dial", http.StatusBadGateway)
			} else {
				_, _, resp := h.rawConnect("example.com:443", "")
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("fallback CONNECT = %d, want 200", resp.StatusCode)
				}
				if e := h.lastAudit(); e.Event != "direct" || e.Decision != "allow" || e.Reason != "target="+wantSecond.String() {
					t.Errorf("fallback audit = %+v, want direct allow to %s", e, wantSecond)
				}
			}
			if got := len(resolveCalls); got != 1 {
				t.Errorf("resolver called %d times, want once", got)
			}
			if got := len(attempts); got != 2 {
				t.Fatalf("dialed %d addresses, want two public addresses", got)
			}
			if first, second := <-attempts, <-attempts; first != wantFirst || second != wantSecond {
				t.Errorf("dialed %s and %s, want %s and %s in order", first, second, wantFirst, wantSecond)
			}
		})
	}
}

func TestDirectAuditWriteFailure(t *testing.T) {
	upstream, peer := net.Pipe()
	defer upstream.Close()
	defer peer.Close()
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = resolveTestPublicAddr
		cfg.DialDirect = func(context.Context, netip.AddrPort) (net.Conn, error) { return upstream, nil }
	})
	enableDirect(h)
	if err := h.audit.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, resp := h.rawConnect("example.com:443", "")
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || err != nil || string(body) != "credenza: audit log unavailable\n" {
		t.Fatalf("CONNECT = %d %q, %v, want 503 audit log unavailable", resp.StatusCode, body, err)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("upstream read after audit failure = %v, want EOF", err)
	}
}

func resolveTestPublicAddr(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{testPublicV4}, nil
}

func TestTokenHostStillIntercepted(t *testing.T) {
	h := newHarness(t, forbidDirectIO(t))
	enableDirect(h)
	tok := h.mintBound(policy.Binding{Header: "Authorization"})
	resp, _ := h.do(newRequest(t, http.MethodGet, "https://api.example.com/", "Bearer "+tok))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET = %d, want 200", resp.StatusCode)
	}
	got, hits := h.upstream()
	if hits != 1 || got.Authorization != "Bearer "+keySecret {
		t.Fatalf("upstream requests = %d, rewritten credential present = %t", hits, got.Authorization == "Bearer "+keySecret)
	}
	if e := h.lastAudit(); e.Event != "proxy" || e.Decision != "allow" || e.Host != "api.example.com" {
		t.Errorf("audit = %+v, want proxy allow for api.example.com", e)
	}
}

func forbidDirectIO(t *testing.T) func(*Config) {
	return func(cfg *Config) {
		cfg.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			t.Error("unexpected direct resolver call")
			return nil, io.ErrUnexpectedEOF
		}
		cfg.DialDirect = func(context.Context, netip.AddrPort) (net.Conn, error) {
			t.Error("unexpected direct dial")
			return nil, io.ErrUnexpectedEOF
		}
	}
}

func wantConnectDenied(h *harness, target, reason string, status int) {
	h.t.Helper()
	_, _, resp := h.rawConnect(target, "")
	defer resp.Body.Close()
	if resp.StatusCode != status {
		h.t.Fatalf("CONNECT = %d, want %d", resp.StatusCode, status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "credenza: denied ("+reason+")\n" {
		h.t.Fatalf("CONNECT body = %q, %v, want denial for %s", body, err, reason)
	}
	if e := h.lastAudit(); e.Decision != "deny" || e.Reason != reason || e.Client != "laptop" {
		h.t.Errorf("CONNECT audit = %+v, want deny for %s", e, reason)
	}
}

func TestDirectCloseClientAndQuota(t *testing.T) {
	upstream, peer := net.Pipe()
	t.Cleanup(func() {
		upstream.Close()
		peer.Close()
	})
	writeStarted := make(chan struct{}, 1)
	upstreamClosed := make(chan struct{}, 1)
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{testPublicV4}, nil
		}
		cfg.DialDirect = func(context.Context, netip.AddrPort) (net.Conn, error) {
			return &observedDirectConn{Conn: upstream, writeStarted: writeStarted, closed: upstreamClosed}, nil
		}
	})
	h.setClient("laptop", func(c *client.Client) {
		c.Direct = true
		c.MaxConns = 1
	})
	conn, br, resp := h.rawConnect("example.com:443", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d, want 200", resp.StatusCode)
	}
	wantConnectDenied(h, "example.com:443", "conn-limit", http.StatusTooManyRequests)
	conn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(conn, "EXAMPLE-NOT-A-SECRET"); err != nil {
		t.Fatal(err)
	}
	// The upstream neither reads nor writes. Revocation must unblock
	// the copy goroutines even when both wait on the upstream socket.
	select {
	case <-writeStarted:
	case <-time.After(time.Second):
		t.Fatal("upstream write did not start")
	}
	deadline := time.Now().Add(time.Second)
	conn.SetReadDeadline(deadline)
	h.handler.CloseClient("laptop")
	if _, err := br.ReadByte(); err != io.EOF {
		t.Errorf("client read after CloseClient = %v, want EOF", err)
	}
	select {
	case <-upstreamClosed:
	case <-time.After(time.Until(deadline)):
		t.Error("upstream still open one second after CloseClient")
	}
}

func TestDirectIdleTimeout(t *testing.T) {
	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()

	synctest.Test(t, func(t *testing.T) {
		const proxySecret = "EXAMPLE-NOT-A-SECRET"
		proxyCA, proxyPEM := newProxyCA(t)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(proxyPEM)
		plain, downstream := net.Pipe()
		conn := tls.Client(plain, &tls.Config{ServerName: proxyHost, RootCAs: pool})
		upstream, peer := net.Pipe()
		defer conn.Close()
		defer downstream.Close()
		defer upstream.Close()
		defer peer.Close()

		h := New(Config{
			Tokens: token.NewRegistry(time.Now),
			Client: func(name string) (client.Client, bool) {
				return client.Client{ProxySecret: proxySecret, Perms: []client.Perm{client.Proxy}, Direct: true, MaxConns: 1}, name == "laptop"
			},
			Audit:      auditLog,
			ErrorLog:   log.New(io.Discard, "", 0),
			Resolver:   resolveTestPublicAddr,
			DialDirect: func(context.Context, netip.AddrPort) (net.Conn, error) { return upstream, nil },
			Certificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return proxyCA.ServerLeaf([]string{proxyHost})
			},
		})
		const timeout = 10 * time.Minute
		if got := h.directIdleTimeout; got != timeout {
			t.Fatalf("default idle timeout = %s, want %s", got, timeout)
		}
		// In-memory connections let the real CONNECT handler and relay run
		// on the simulated clock.
		listener := &fakeListener{conns: make(chan net.Conn, 1)}
		listener.conns <- &fakeConn{
			Conn:   downstream,
			remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.10:1001")),
		}
		defer close(listener.conns)
		server := NewServer("", h, h.cfg.ErrorLog)
		go server.Serve(h.Listener(listener))

		if _, err := fmt.Fprintf(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: %s\r\n\r\n",
			basic("laptop", proxySecret)); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT = %d, want 200", resp.StatusCode)
		}
		synctest.Wait()

		// Keep each direction active on its own for longer than the timeout.
		for _, direction := range []struct {
			name string
			src  io.Writer
			dst  io.Reader
		}{{"to upstream", conn, peer}, {"to client", peer, br}} {
			for range 2 {
				synctest.Sleep(3 * timeout / 4)
				if _, err := io.WriteString(direction.src, "a"); err != nil {
					t.Fatalf("write %s while active: %v", direction.name, err)
				}
				var data [1]byte
				if _, err := io.ReadFull(direction.dst, data[:]); err != nil || data[0] != 'a' {
					t.Fatalf("read %s while active = %q, %v", direction.name, data, err)
				}
				// Wait for the relay to record the completed I/O before
				// advancing simulated time.
				synctest.Wait()
			}
		}

		synctest.Sleep(timeout - time.Nanosecond)
		if got := directQuotaInUse(h); got != 1 {
			t.Fatalf("quota slots just before idle expiry = %d, want one", got)
		}
		synctest.Sleep(time.Nanosecond)
		if got := directQuotaInUse(h); got != 0 {
			t.Fatalf("quota slots at idle expiry = %d, want zero", got)
		}
		if _, err := br.ReadByte(); err != io.EOF {
			t.Errorf("client read after idle expiry = %v, want EOF", err)
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("upstream read after idle expiry = %v, want EOF", err)
		}
	})
}

func TestDirectTCPHalfCloseReleasesQuota(t *testing.T) {
	upstream, peer := directTCPPair(t)
	h := newHarness(t, func(cfg *Config) {
		cfg.Resolver = resolveTestPublicAddr
		cfg.DialDirect = func(context.Context, netip.AddrPort) (net.Conn, error) { return upstream, nil }
	})
	h.setClient("laptop", func(c *client.Client) {
		c.Direct = true
		c.MaxConns = 1
	})
	conn, br, resp := h.rawConnect("example.com:443", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %d, want 200", resp.StatusCode)
	}
	// The client half-closes its side of the proxy's TLS connection.
	clientTLS := conn.(*tls.Conn)
	deadline := time.Now().Add(2 * time.Second)
	clientTLS.SetDeadline(deadline)
	peer.SetDeadline(deadline)
	const request, reply = "EXAMPLE-NOT-A-SECRET-1", "EXAMPLE-NOT-A-SECRET-2"
	if _, err := io.WriteString(clientTLS, request); err != nil {
		t.Fatal(err)
	}
	if err := clientTLS.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(peer); string(got) != request || err != nil {
		t.Fatalf("upstream read = %q, %v, want request followed by EOF", got, err)
	}
	if _, err := io.WriteString(peer, reply); err != nil {
		t.Fatal(err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(br); string(got) != reply || err != nil {
		t.Fatalf("client read = %q, %v, want reply followed by EOF", got, err)
	}
	wantDirectQuotaReleased(h)
}

func directTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peer, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	upstream, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	return upstream, peer
}

func wantDirectQuotaReleased(h *harness) {
	h.t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		if directQuotaInUse(h.handler) == 0 {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatal("ended direct tunnel still holds the client quota slot")
		}
		time.Sleep(time.Millisecond)
	}
}

func directQuotaInUse(h *Handler) int {
	table := h.conns
	table.mu.Lock()
	defer table.mu.Unlock()
	return len(table.byClient["laptop"])
}

type observedDirectConn struct {
	net.Conn
	writeStarted chan<- struct{}
	closed       chan<- struct{}
}

func (c *observedDirectConn) Write(p []byte) (int, error) {
	c.writeStarted <- struct{}{}
	return c.Conn.Write(p)
}

func (c *observedDirectConn) Close() error {
	err := c.Conn.Close()
	select {
	case c.closed <- struct{}{}:
	default:
	}
	return err
}

func TestDirectPublicAddr(t *testing.T) {
	nonPublic := []string{
		"10.0.0.10", "172.16.0.1", "172.31.255.255", "192.168.0.1", "fd00::1",
		"127.0.0.1", "::1", "169.254.1.1", "fe80::1%example.com",
		"224.0.0.1", "239.0.0.1", "ff02::1", "ff0e::1",
		"0.0.0.0", "::", "100.64.0.1", "100.127.255.255", "192.0.0.1", "198.18.0.1", "198.19.255.255",
		"192.0.2.10", "198.51.100.10", "203.0.113.10", "2001:db8::1",
		"0.1.0.1", "240.0.0.1", "255.255.255.255", "64:ff9b::a00:a", "2002:a00:a::1",
		"64:ff9b:1::a00:a", "2001::1", "2001:2::1", "3fff::1", "::10.0.0.1", "fec0::1",
	}
	for _, s := range nonPublic {
		a := netip.MustParseAddr(s)
		if publicAddr(a) {
			t.Errorf("publicAddr(%s) = true, want false", a)
		}
		if a.Is4() {
			mapped := netip.AddrFrom16(a.As16())
			if publicAddr(mapped) {
				t.Errorf("publicAddr(%s) = true, want false", mapped)
			}
		}
	}
	if publicAddr(netip.Addr{}) {
		t.Error("the zero address passed")
	}
	for _, a := range []netip.Addr{testPublicV4, netip.AddrFrom16(testPublicV4.As16()), testPublicV6, testPublicV6.WithZone("example.com")} {
		if !publicAddr(a) {
			t.Errorf("publicAddr(%s) = false, want true", a)
		}
	}
}
