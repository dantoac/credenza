// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
)

// The address passed to the fake dialer must look public. The fake uses
// net.Pipe, so the test never connects to this address.
var testPublicV4 = netip.AddrFrom4([4]byte{192, 0, 1, 1})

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
	conn, err := net.Dial("tcp", h.broker.Listener.Addr().String())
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
		e.Client != "laptop" || e.Host != "example.com" || e.Addr != wantSource {
		t.Errorf("CONNECT audit = %+v, want direct allow for laptop at %s", e, wantSource)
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
		"10.0.0.10", "172.16.0.1", "192.168.0.1", "fd00::1",
		"127.0.0.1", "::1", "169.254.1.1", "fe80::1%example.com",
		"224.0.0.1", "239.0.0.1", "ff02::1", "ff0e::1",
		"0.0.0.0", "::", "100.64.0.1", "192.0.0.1", "198.18.0.1",
		"192.0.2.10", "198.51.100.10", "203.0.113.10", "2001:db8::1",
		"0.1.0.1", "240.0.0.1", "255.255.255.255", "64:ff9b::a00:a", "2002:a00:a::1",
		"64:ff9b:1::a00:a", "2001::1", "2001:2::1", "3fff::1",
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
	publicV6 := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb9, 15: 1})
	for _, a := range []netip.Addr{testPublicV4, netip.AddrFrom16(testPublicV4.As16()), publicV6, publicV6.WithZone("example.com")} {
		if !publicAddr(a) {
			t.Errorf("publicAddr(%s) = false, want true", a)
		}
	}
}
