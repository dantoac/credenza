// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/policy"
)

// wsGUID is the fixed string of RFC 6455 section 1.3.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// writeWSText writes one unfragmented text frame of payload (under 126
// bytes), masked when mask is set, as a client must.
func writeWSText(w io.Writer, payload string, mask bool) error {
	b := []byte{0x81, byte(len(payload))}
	p := []byte(payload)
	if mask {
		var key [4]byte
		if _, err := rand.Read(key[:]); err != nil {
			return err
		}
		b[1] |= 0x80
		b = append(b, key[:]...)
		for i := range p {
			p[i] ^= key[i%4]
		}
	}
	_, err := w.Write(append(b, p...))
	return err
}

// readWSText reads one unfragmented text frame of under 126 bytes and
// returns its payload, unmasked.
func readWSText(r io.Reader) (string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != 0x81 {
		return "", errors.New("not a final text frame")
	}
	n := int(hdr[1] & 0x7f)
	if n >= 126 {
		return "", errors.New("frame too long for the test")
	}
	var key [4]byte
	masked := hdr[1]&0x80 != 0
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return "", err
		}
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", err
	}
	if masked {
		for i := range p {
			p[i] ^= key[i%4]
		}
	}
	return string(p), nil
}

// serveWSEcho is an upstream WebSocket endpoint: it requires the real
// secret in Authorization, answers 101 and echoes text frames until the
// connection ends.
func serveWSEcho(w http.ResponseWriter, r *http.Request) {
	serveWSEchoHeader(w, r, "")
}

// serveWSEchoAuth is serveWSEcho with the received Authorization echoed
// in an X-Echo header of the 101.
func serveWSEchoAuth(w http.ResponseWriter, r *http.Request) {
	serveWSEchoHeader(w, r, "X-Echo: "+r.Header.Get("Authorization")+"\r\n")
}

// serveWSEchoHeader is serveWSEcho with the header lines extra in the 101.
func serveWSEchoHeader(w http.ResponseWriter, r *http.Request, extra string) {
	if r.Header.Get("Authorization") != "Bearer "+keySecret {
		http.Error(w, "bad credential", http.StatusUnauthorized)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "not a websocket request", http.StatusBadRequest)
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: "+wsAccept(key)+"\r\n"+extra+"\r\n")
	if brw.Flush() != nil {
		return
	}
	for {
		msg, err := readWSText(brw)
		if err != nil {
			return
		}
		if writeWSText(conn, msg, false) != nil {
			return
		}
	}
}

// wsOpen opens a tunnel to api.example.com as laptop and sends a
// WebSocket opening request with tok as a bearer token. It returns the
// tunnel, its reader and the response.
func (h *harness) wsOpen(tok, extra string) (net.Conn, *bufio.Reader, *http.Response) {
	h.t.Helper()
	return h.wsOpenAt("api.example.com", "/v1/responses", tok, extra)
}

// wsOpenAt is wsOpen to host and path.
func (h *harness) wsOpenAt(host, path, tok, extra string) (net.Conn, *bufio.Reader, *http.Response) {
	h.t.Helper()
	tc, err := h.tunnelAs("laptop", host)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { tc.Close() })
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		h.t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	raw := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nAuthorization: Bearer " + tok + "\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n" + extra + "\r\n"
	if _, err := io.WriteString(tc, raw); err != nil {
		h.t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		h.t.Fatal(err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wsAccept(key) {
			h.t.Fatalf("Sec-WebSocket-Accept %q, want %q", got, wsAccept(key))
		}
	}
	return tc, br, resp
}

const wsUpgrade = "Upgrade: websocket\r\nConnection: Upgrade\r\n"

// wsEstablished opens a WebSocket through the broker to the echo endpoint
// and checks one echoed message.
func (h *harness) wsEstablished() (net.Conn, *bufio.Reader) {
	h.t.Helper()
	tc, br, _ := h.wsEstablishedWith(serveWSEcho)
	return tc, br
}

// wsEstablishedWith is wsEstablished with the upstream endpoint respond;
// it also returns the 101 the client received.
func (h *harness) wsEstablishedWith(respond http.HandlerFunc) (net.Conn, *bufio.Reader, *http.Response) {
	h.t.Helper()
	h.setRespond(respond)
	tok := h.mintBound(policy.Binding{Header: "Authorization"})
	tc, br, resp := h.wsOpen(tok, wsUpgrade)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(resp.Body)
		h.t.Fatalf("status %d, body %q, want 101", resp.StatusCode, body)
	}
	if err := writeWSText(tc, "hello", true); err != nil {
		h.t.Fatal(err)
	}
	tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	msg, err := readWSText(br)
	if err != nil {
		h.t.Fatalf("echo: %v", err)
	}
	if msg != "hello" {
		h.t.Fatalf("echo %q, want hello", msg)
	}
	tc.SetReadDeadline(time.Time{})
	return tc, br, resp
}

func TestWebSocketHandshakeRewritten(t *testing.T) {
	h := newHarness(t)
	h.wsEstablished()
	got, n := h.upstream()
	if n != 1 {
		t.Fatalf("upstream hit %d times, want 1", n)
	}
	if got.Method != http.MethodGet || got.Path != "/v1/responses" || got.Authorization != "Bearer "+keySecret {
		t.Errorf("upstream got %s %s with Authorization %q", got.Method, got.Path, got.Authorization)
	}
	e := h.lastAudit()
	if e.Decision != "allow" || e.Reason != "websocket" || e.Path != "/v1/responses" {
		t.Errorf("audit %+v, want allow websocket", e)
	}
	if strings.Contains(h.errLog.String(), keySecret) {
		t.Error("the secret reached the error log")
	}
}

// A 101 header that echoes the credential is dropped before the client
// sees the 101.
func TestWebSocket101HeadersScrubbed(t *testing.T) {
	h := newHarness(t)
	_, _, resp := h.wsEstablishedWith(serveWSEchoAuth)
	if v, ok := resp.Header["X-Echo"]; ok {
		t.Errorf("X-Echo reached the client: %d values", len(v))
	}
	for name, vals := range resp.Header {
		for _, v := range vals {
			if strings.Contains(v, keySecret) {
				t.Errorf("101 header %s carries the secret", name)
			}
		}
	}
	if !strings.Contains(h.errLog.String(), dropLine) || strings.Contains(h.errLog.String(), "X-Echo") {
		t.Errorf("ErrorLog %q, want a drop line without the header name", h.errLog.String())
	}
}

func TestWebSocketOtherUpgradeDenied(t *testing.T) {
	cases := []struct{ name, headers string }{
		{"h2c", "Upgrade: h2c\r\nConnection: Upgrade\r\n"},
		{"h2c without connection", "Upgrade: h2c\r\n"},
		{"connection token only", "Connection: keep-alive, Upgrade\r\n"},
		{"two protocols", "Upgrade: websocket, h2c\r\nConnection: Upgrade\r\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.setRespond(serveWSEcho)
			tok := h.mintBound(policy.Binding{Header: "Authorization"})
			_, _, resp := h.wsOpen(tok, c.headers)
			body, _ := io.ReadAll(resp.Body)
			h.wantDenied(resp, string(body), "upgrade")
		})
	}
}

func TestWebSocketCutOnRevoke(t *testing.T) {
	cases := []struct {
		name string
		cut  func(h *harness)
	}{
		{"revoke", func(h *harness) {
			if n := h.tokens.RevokeOwner("laptop"); n == 0 {
				h.t.Fatal("nothing revoked")
			}
		}},
		{"close client", func(h *harness) { h.handler.CloseClient("laptop") }},
		{"expiry", func(h *harness) {
			h.clock.Advance(2 * time.Hour) // past the 1h ttl of mintBound
			if n := h.tokens.Prune(); n == 0 {
				h.t.Fatal("nothing pruned")
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			tc, br := h.wsEstablished()
			start := time.Now()
			c.cut(h)
			tc.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, err := readWSText(br)
			elapsed := time.Since(start)
			var ne net.Error
			if err == nil || errors.As(err, &ne) && ne.Timeout() {
				t.Fatalf("read after the cut: %v, want the tunnel closed", err)
			}
			if elapsed >= time.Second {
				t.Errorf("tunnel closed after %v, want under 1s", elapsed)
			}
			waitNoTunnelGoroutines(t)
		})
	}
}

// tunnelFrames are the functions of the goroutines that serve a tunnel
// and its WebSocket copy.
var tunnelFrames = []string{
	"httputil.(*ReverseProxy).handleUpgradeResponse",
	"httputil.switchProtocolCopier",
	"proxy.(*tunnel).ServeHTTP",
	"proxy.(*Handler).serveTunnel",
}

// waitNoTunnelGoroutines fails t when, within 2s, goroutines serving a
// tunnel are still running. No proxy test runs in parallel, so any left
// belong to the test that just cut its tunnel.
func waitNoTunnelGoroutines(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	buf := make([]byte, 1<<20)
	for {
		stacks := string(buf[:runtime.Stack(buf, true)])
		left := ""
		for _, f := range tunnelFrames {
			if strings.Contains(stacks, f) {
				left = f
				break
			}
		}
		if left == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a goroutine in %s is still running after the cut", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWebSocketRenewableCurrentValue(t *testing.T) {
	h := newHarness(t, withSource(renewableSource()))
	tok := h.mintRenewable()
	h.setRespond(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer EXAMPLE-ACCESS-1" {
			http.Error(w, "bad credential", http.StatusUnauthorized)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+wsAccept(key)+"\r\n\r\n")
		brw.Flush()
	})
	_, _, resp := h.wsOpenAt(renewableHost, "/backend-api/codex/responses", tok, wsUpgrade)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d, body %q, want 101", resp.StatusCode, body)
	}
	if got, _ := h.upstream(); got.Authorization != "Bearer EXAMPLE-ACCESS-1" {
		t.Fatalf("upstream Authorization %q, want Bearer EXAMPLE-ACCESS-1", got.Authorization)
	}
	if e := h.lastAudit(); e.Decision != "allow" || e.Reason != reasonWebSocket || e.Secret != renewableName {
		t.Fatalf("audit %+v, want allow websocket for codex", e)
	}
}
