// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/client"
)

func TestParseProxyAuth(t *testing.T) {
	cases := []struct {
		in, name, secret string
		ok               bool
	}{
		{"Basic " + b64("laptop:canary-1"), "laptop", "canary-1", true},
		{"basic " + b64("worker-1:canary:2"), "worker-1", "canary:2", true}, // the secret may hold a colon
		{"Basic " + b64(":canary-1"), "", "", false},                        // no name
		{"Basic " + b64("laptop:"), "", "", false},                          // no secret
		{"Basic " + b64("laptop"), "", "", false},                           // no colon
		{"Basic " + b64("Laptop:canary-1"), "", "", false},                  // not a client name
		{"Basic " + b64("owner:canary-1"), "", "", false},                   // reserved name
		{"Basic " + b64("laptop:canary\n1"), "", "", false},                 // control byte in the secret
		{"Basic  " + b64("laptop:canary-1"), "", "", false},                 // two spaces
		{"Basic " + b64("laptop:canary-1") + "\r\n", "", "", false},
		{"Basic not-base64!", "", "", false},
		{"Bearer " + b64("laptop:canary-1"), "", "", false}, // Basic only
		{"Basic", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		name, secret, ok := parseProxyAuth(c.in)
		if name != c.name || secret != c.secret || ok != c.ok {
			t.Errorf("parseProxyAuth(%q) = %q, %q, %v; want %q, %q, %v", c.in, name, secret, ok, c.name, c.secret, c.ok)
		}
	}
}

// connectStatus sends a CONNECT for code.example.com:443 with extra header
// lines and returns the response.
func (h *harness) connectStatus(extra string) *http.Response {
	h.t.Helper()
	_, _, resp := h.rawConnectAs("", "code.example.com:443", extra)
	return resp
}

func TestProxyAuthMissing407(t *testing.T) {
	h := newHarness(t)
	resp := h.connectStatus("")
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status %d, want 407", resp.StatusCode)
	}
	if got := resp.Header.Get("Proxy-Authenticate"); got != `Basic realm="credenza"` {
		t.Errorf("Proxy-Authenticate %q", got)
	}
	if events := h.auditEvents(); len(events) != 0 {
		t.Errorf("audit events %+v, want none", events)
	}
	if lines := h.unauditedLines(); len(lines) != 1 || !strings.Contains(lines[0], "(client 1, not-connect 0, conn-limit 0, rate-limited 0)") {
		t.Errorf("ErrorLog lines %q", lines)
	}
}

func TestProxyAuthWrongSecret(t *testing.T) {
	h := newHarness(t)
	cases := map[string]string{
		"wrong secret":   basic("laptop", "EXAMPLE-NOT-A-SECRET-1"),
		"unknown client": basic("worker-9", h.proxySecret("laptop")),
		"other's secret": basic("laptop", h.proxySecret("worker-1")),
	}
	for name, auth := range cases {
		resp := h.connectStatus("Proxy-Authorization: " + auth + "\r\n")
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: status %d, want 407", name, resp.StatusCode)
		}
	}
	resp := h.connectStatus(h.proxyAuthLine("laptop") + h.proxyAuthLine("laptop"))
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("two Proxy-Authorization headers: status %d, want 407", resp.StatusCode)
	}
	h.setClient("laptop", func(c *client.Client) { c.Perms = nil })
	if resp := h.connectStatus(h.proxyAuthLine("laptop")); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("client without the proxy permission: status %d, want 407", resp.StatusCode)
	}
	if events := h.auditEvents(); len(events) != 0 {
		t.Errorf("audit events %+v, want none", events)
	}
}

func TestProxyAuthFromRange(t *testing.T) {
	h := newHarness(t)
	h.setClient("laptop", func(c *client.Client) {
		c.From = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	})
	if resp := h.connectStatus(h.proxyAuthLine("laptop")); resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status %d, want 407", resp.StatusCode)
	}
	h.setClient("laptop", func(c *client.Client) {
		c.From = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	})
	if resp := h.connectStatus(h.proxyAuthLine("laptop")); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d from an allowed range, want 200", resp.StatusCode)
	}
}

func TestProxyAuthIPv6Zone(t *testing.T) {
	h := newHarness(t)
	h.setClient("laptop", func(c *client.Client) {
		c.From = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	})
	r := &http.Request{
		Header:     http.Header{"Proxy-Authorization": {basic("laptop", h.proxySecret("laptop"))}},
		RemoteAddr: "[2001:db8::1%en0]:5000",
	}
	name, _, _, ok := h.handler.authenticate(r)
	if !ok || name != "laptop" {
		t.Fatalf("authenticate from a zoned address = %q, %v; want laptop, true", name, ok)
	}
	r.RemoteAddr = "[fe80::1%en0]:5000"
	if _, _, _, ok := h.handler.authenticate(r); ok {
		t.Fatal("authenticate from outside From succeeded")
	}
	if a, ok := remoteAddr("[::ffff:192.0.2.7]:1"); !ok || a != netip.MustParseAddr("192.0.2.7") {
		t.Errorf("remoteAddr of a mapped address = %v, %v", a, ok)
	}
	if _, ok := remoteAddr("garbage"); ok {
		t.Error("remoteAddr accepted garbage")
	}
}

func TestProxyAuthChallengeThenRetry(t *testing.T) {
	h := newHarness(t)
	conn, br, resp := h.rawConnectAs("", "code.example.com:443", "")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status %d, want 407", resp.StatusCode)
	}
	if got := resp.Header.Get("Proxy-Authenticate"); got != `Basic realm="credenza"` {
		t.Errorf("Proxy-Authenticate %q", got)
	}
	if resp.Close {
		t.Fatal("407 carries Connection: close")
	}
	// git repeats the CONNECT on the same connection.
	io.WriteString(conn, "CONNECT code.example.com:443 HTTP/1.1\r\nHost: code.example.com:443\r\n"+h.proxyAuthLine("laptop")+"\r\n")
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("repeated CONNECT on the same connection: status %d, want 200", resp.StatusCode)
	}
	if _, _, resp := h.rawConnect("code.example.com:443", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT with the header on a new connection: status %d, want 200", resp.StatusCode)
	}
}

func TestPresenterMismatch(t *testing.T) {
	h := newHarness(t)
	gh, _ := h.mintFor("worker-1", "worker-1")
	resp, body := h.do(newRequest(t, "GET", "https://code.example.com/repos/example/app/pulls", "token "+gh))
	if resp.StatusCode != http.StatusForbidden || body != "credenza: denied (presenter)\n" {
		t.Fatalf("status %d body %q, want 403 presenter", resp.StatusCode, body)
	}
	if n := h.hitCount(); n != 0 {
		t.Errorf("upstream hit %d times", n)
	}
	if e := h.lastAudit(); e.Reason != "presenter" || e.Decision != "deny" || e.Client != "laptop" {
		t.Errorf("audit %+v", e)
	}
	// worker-1 is accepted by laptop and presents laptop's tokens.
	gh, _ = h.mintFor("worker-1", "laptop")
	if resp, _ := h.do(newRequest(t, "GET", "https://code.example.com/repos/example/app/pulls", "token "+gh)); resp.StatusCode != http.StatusOK {
		t.Fatalf("token of worker-1 presented by laptop: status %d, want 200", resp.StatusCode)
	}
	if e := h.lastAudit(); e.Decision != "allow" || e.Client != "laptop" {
		t.Errorf("audit %+v", e)
	}
}

func TestAcceptNarrowedDeniesNextRequest(t *testing.T) {
	h := newHarness(t)
	gh, _ := h.mintFor("laptop", "worker-1")
	tc, err := h.tunnelAs("worker-1", "code.example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	br := bufio.NewReader(tc)
	get := func() *http.Response {
		t.Helper()
		io.WriteString(tc, "GET /repos/example/app/pulls HTTP/1.1\r\nHost: code.example.com\r\nAuthorization: token "+gh+"\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	if resp := get(); resp.StatusCode != http.StatusOK {
		t.Fatalf("first request: status %d, want 200", resp.StatusCode)
	}
	h.setClient("worker-1", func(c *client.Client) { c.Accept = nil })
	if resp := get(); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("request after Accept narrowed: status %d, want 403", resp.StatusCode)
	}
	if e := h.lastAudit(); e.Reason != "presenter" || e.Client != "worker-1" {
		t.Errorf("audit %+v", e)
	}
	if n := h.hitCount(); n != 1 {
		t.Errorf("upstream hit %d times, want 1", n)
	}
}

func TestClientRemoveCutsOpenTunnel(t *testing.T) {
	h := newHarness(t)
	ended, _ := streamUntilCut(t, h, "worker-1", time.Hour)
	stillOpen(t, ended, 100*time.Millisecond, "before CloseClient")
	h.handler.CloseClient("worker-1") // no tunnel of worker-1: nothing happens
	stillOpen(t, ended, 100*time.Millisecond, "after CloseClient of another client")
	start := time.Now()
	h.handler.CloseClient("laptop")
	select {
	case <-ended:
		if d := time.Since(start); d >= time.Second {
			t.Errorf("stream ended after %v, want under 1s", d)
		}
	case <-time.After(time.Second):
		t.Fatal("stream still open 1s after CloseClient")
	}
}

// TestTunnelRechecksClient: every request in an open tunnel re-checks the
// client's current record: proxy permission, proxy secret and From.
func TestTunnelRechecksClient(t *testing.T) {
	changes := map[string]func(*client.Client){
		"secret rotated": func(c *client.Client) { c.ProxySecret = "EXAMPLE-NOT-A-SECRET-2" },
		"proxy removed":  func(c *client.Client) { c.Perms = nil },
		"from narrowed":  func(c *client.Client) { c.From = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")} },
		"removed":        nil,
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			tc, err := h.tunnelAs("laptop", "code.example.com")
			if err != nil {
				t.Fatal(err)
			}
			defer tc.Close()
			br := bufio.NewReader(tc)
			get := func() *http.Response {
				t.Helper()
				io.WriteString(tc, "GET /repos/example/app/pulls HTTP/1.1\r\nHost: code.example.com\r\nAuthorization: token "+h.ghTok+"\r\n\r\n")
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return resp
			}
			if resp := get(); resp.StatusCode != http.StatusOK {
				t.Fatalf("first request: status %d", resp.StatusCode)
			}
			if change == nil {
				h.clientsMu.Lock()
				delete(h.clients, "laptop")
				h.clientsMu.Unlock()
			} else {
				h.setClient("laptop", change)
			}
			resp := get()
			if resp.StatusCode != http.StatusForbidden || !resp.Close {
				t.Fatalf("request after the change: status %d close %v, want 403 and close", resp.StatusCode, resp.Close)
			}
			if e := h.lastAudit(); e.Reason != "client" || e.Client != "laptop" {
				t.Errorf("audit %+v", e)
			}
			if n := h.hitCount(); n != 1 {
				t.Errorf("upstream hit %d times, want 1", n)
			}
		})
	}
}

// TestConnectRechecksAfterPromote: a record that changes between the
// authentication and the quota move ends the CONNECT without a tunnel.
func TestConnectRechecksAfterPromote(t *testing.T) {
	var calls int
	var mu sync.Mutex
	h := newHarness(t, func(cfg *Config) {
		lookup := cfg.Client
		cfg.Client = func(name string) (client.Client, bool) {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			if n > 1 {
				return client.Client{}, false // removed right after the first check
			}
			return lookup(name)
		}
	})
	_, br, resp := h.rawConnect("code.example.com:443", "")
	if resp.StatusCode != http.StatusProxyAuthRequired || !resp.Close {
		t.Fatalf("status %d close %v, want 407 and close", resp.StatusCode, resp.Close)
	}
	io.Copy(io.Discard, resp.Body)
	if _, err := br.ReadByte(); err != io.EOF {
		t.Errorf("read after the 407: %v, want EOF", err)
	}
}

// unauthCounts returns the unauthenticated connections and laptop's.
func (h *harness) unauthCounts() (unauth, laptop int) {
	t := h.handler.conns
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.unauth, len(t.byClient["laptop"])
}

// challenged opens a connection whose CONNECT got a 407 and returns it
// with its reader.
func (h *harness) challenged() (net.Conn, *bufio.Reader) {
	h.t.Helper()
	conn, br, resp := h.rawConnectAs("", "code.example.com:443", "")
	if resp.StatusCode != http.StatusProxyAuthRequired {
		h.t.Fatalf("status %d, want 407", resp.StatusCode)
	}
	io.Copy(io.Discard, resp.Body)
	return conn, br
}

// wantClosed fails unless the peer closes conn within d, sending nothing
// more than an optional answer with status.
func wantClosed(t *testing.T, conn net.Conn, br *bufio.Reader, d time.Duration, status int) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(d))
	if status != 0 {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("reading the answer: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != status || !resp.Close {
			t.Fatalf("status %d close %v, want %d and close", resp.StatusCode, resp.Close, status)
		}
	}
	// EOF, or a reset when the peer closed with our bytes unread.
	b, err := io.ReadAll(br)
	var ne net.Error
	if len(b) != 0 || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("read %q, %v; want the connection closed", b, err)
	}
}

func TestChallengeLoopStaysUnauthenticated(t *testing.T) {
	h := newHarness(t)
	conn, br := h.challenged()
	if u, l := h.unauthCounts(); u != 1 || l != 0 {
		t.Fatalf("after the 407: unauthenticated %d, laptop %d; want 1, 0", u, l)
	}
	io.WriteString(conn, "CONNECT code.example.com:443 HTTP/1.1\r\nHost: code.example.com:443\r\n\r\n")
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("second CONNECT without the header: %v %v", resp, err)
	}
	io.Copy(io.Discard, resp.Body)
	if u, l := h.unauthCounts(); u != 1 || l != 0 {
		t.Fatalf("after the second 407: unauthenticated %d, laptop %d; want 1, 0", u, l)
	}
	io.WriteString(conn, "CONNECT code.example.com:443 HTTP/1.1\r\nHost: code.example.com:443\r\n"+h.proxyAuthLine("laptop")+"\r\n")
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT with the header: %v %v", resp, err)
	}
	if u, l := h.unauthCounts(); u != 0 || l != 1 {
		t.Fatalf("after the 200: unauthenticated %d, laptop %d; want 0, 1", u, l)
	}
}

func TestChallengePartialHeadCutAtLifetime(t *testing.T) {
	h := newHarness(t)
	h.handler.conns.setLifetime(time.Second)
	conn, br := h.challenged()
	io.WriteString(conn, "CONNECT code.example.com:443 HTTP/1.1\r\nHost: code.exa")
	wantClosed(t, conn, br, 2*time.Second, 0)
	// limitConn.Close closes the socket before it frees the slot, so the
	// peer can see EOF a few microseconds before the count drops (every
	// run on Linux). Wait for the count, bounded, instead of reading it
	// once.
	deadline := time.Now().Add(2 * time.Second)
	for {
		u, _ := h.unauthCounts()
		if u == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unauthenticated %d two seconds after the cut, want 0", u)
		}
		runtime.Gosched()
	}
}

func TestChallengeThenNotConnect(t *testing.T) {
	h := newHarness(t)
	conn, br := h.challenged()
	io.WriteString(conn, "GET http://code.example.com/ HTTP/1.1\r\nHost: code.example.com\r\n\r\n")
	wantClosed(t, conn, br, 2*time.Second, http.StatusForbidden)
}

func TestChallengeThenConnectWithBody(t *testing.T) {
	cases := map[string]string{
		"content-length": "Content-Length: 5\r\n\r\nhello",
		"chunked":        "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
	}
	for name, rest := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			conn, br := h.challenged()
			io.WriteString(conn, "CONNECT code.example.com:443 HTTP/1.1\r\nHost: code.example.com:443\r\n"+h.proxyAuthLine("laptop")+rest)
			wantClosed(t, conn, br, 2*time.Second, 0)
		})
	}
}

func TestChallengeThenHugeHead(t *testing.T) {
	h := newHarness(t)
	conn, br := h.challenged()
	big := strings.Repeat("a", 40<<10)
	head := "CONNECT code.example.com:443 HTTP/1.1\r\nHost: code.example.com:443\r\nX-Big: " + big + "\r\n" + h.proxyAuthLine("laptop") + "\r\n"
	written := make(chan struct{})
	go func() {
		defer close(written)
		io.WriteString(conn, head) // fails once the proxy closes: expected
	}()
	wantClosed(t, conn, br, 2*time.Second, 0)
	conn.Close() // unblocks a write still in progress
	<-written
}

// TestFirstConnectWithBody: a first CONNECT with a body gets the same
// answer as a repeated one: the connection is closed, no tunnel.
func TestFirstConnectWithBody(t *testing.T) {
	cases := map[string]string{
		"content-length": "Content-Length: 5\r\n\r\nhello",
		"chunked":        "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
	}
	for name, rest := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			conn, err := net.Dial("tcp", h.broker.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, "CONNECT code.example.com:443 HTTP/1.1\r\nHost: code.example.com:443\r\n"+h.proxyAuthLine("laptop")+rest)
			wantClosed(t, conn, bufio.NewReader(conn), 2*time.Second, 0)
		})
	}
}
