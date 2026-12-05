// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestProxyListenerTLSOnly: a CONNECT in clear text gets no tunnel and
// the connection closes; over TLS with a valid Basic it gets a 200.
func TestProxyListenerTLSOnly(t *testing.T) {
	h := newHarness(t)
	conn, err := net.Dial("tcp", h.broker.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, withProxyAuth(h, "CONNECT repo.example.com:443 HTTP/1.1\r\nHost: repo.example.com:443\r\n\r\n"))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("clear-text CONNECT: %v, want the connection closed", err)
	}
	if strings.Contains(string(got), " 200 ") || strings.Contains(string(got), " 407 ") {
		t.Fatalf("clear-text CONNECT answered %q", got)
	}
	if ev := h.auditEvents(); len(ev) != 0 {
		t.Errorf("audit events %+v after a clear-text CONNECT, want none", ev)
	}

	_, _, resp := h.rawConnect("repo.example.com:443", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT over TLS: status %d, want 200", resp.StatusCode)
	}
}

// TestProxyListener407OverTLS: a CONNECT without Proxy-Authorization gets
// a 407 with Proxy-Authenticate inside TLS, and the same connection then
// authenticates, as git does.
func TestProxyListener407OverTLS(t *testing.T) {
	h := newHarness(t)
	conn, br, resp := h.rawConnectAs("", "repo.example.com:443", "")
	if _, ok := conn.(*tls.Conn); !ok {
		t.Fatalf("connection is %T, want *tls.Conn", conn)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") != `Basic realm="credenza"` || resp.Close {
		t.Fatalf("status %d Proxy-Authenticate %q close %v, want 407, a Basic challenge, connection kept",
			resp.StatusCode, resp.Header.Get("Proxy-Authenticate"), resp.Close)
	}
	fmt.Fprintf(conn, "CONNECT repo.example.com:443 HTTP/1.1\r\nHost: repo.example.com:443\r\n%s\r\n", h.proxyAuthLine("laptop"))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT after the 407: status %d, want 200", resp.StatusCode)
	}
}

// TestProxyListenerTLSConfig: TLS 1.2 at least, HTTP/1.1 only, no
// session tickets.
func TestProxyListenerTLSConfig(t *testing.T) {
	h := newHarness(t)
	cfg := h.handler.tlsConfig()
	if cfg.MinVersion != tls.VersionTLS12 || !slices.Equal(cfg.NextProtos, []string{"http/1.1"}) || !cfg.SessionTicketsDisabled {
		t.Errorf("TLS config MinVersion %x NextProtos %q SessionTicketsDisabled %v", cfg.MinVersion, cfg.NextProtos, cfg.SessionTicketsDisabled)
	}
	old := &tls.Config{ServerName: proxyHost, RootCAs: h.proxyPool, MaxVersion: tls.VersionTLS11}
	if c, err := tls.Dial("tcp", h.broker.Listener.Addr().String(), old); err == nil {
		c.Close()
		t.Error("a TLS 1.1 handshake succeeded")
	}
	c, err := h.dialBroker()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if p := c.(*tls.Conn).ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Errorf("negotiated %q, want http/1.1", p)
	}
}

// TestProxyTLSHandshakeErrorCounted: a failed handshake is counted, not
// logged: its error may quote what the peer sent (here an ALPN name).
func TestProxyTLSHandshakeErrorCounted(t *testing.T) {
	h := newHarness(t)
	cfg := &tls.Config{ServerName: proxyHost, RootCAs: h.proxyPool, NextProtos: []string{"canary-1"}}
	if c, err := tls.Dial("tcp", h.broker.Listener.Addr().String(), cfg); err == nil {
		c.Close()
		t.Fatal("handshake with an unknown ALPN protocol succeeded")
	}
	waitFor(t, "the tls count", func() bool { return len(h.unauditedLines()) == 1 })
	if log := h.errLog.String(); strings.Contains(log, "canary-1") || !strings.Contains(h.unauditedLines()[0], ", tls-handshake 1)") {
		t.Errorf("ErrorLog %q, want one count line with tls-handshake 1 and no peer text", log)
	}
}

// TestProxyCloseClientTLS: CloseClient ends a client's tunnel over the
// TLS listener.
func TestProxyCloseClientTLS(t *testing.T) {
	h := newHarness(t)
	conn, br, resp := h.rawConnect("repo.example.com:443", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: status %d", resp.StatusCode)
	}
	h.handler.CloseClient("laptop")
	// Fails on a timeout: the tunnel must end, not just stay silent.
	wantClosed(t, conn, br, 5*time.Second, 0)
}

// TestProxyHalfOpenHandshakeExpires: a connection that sends part of a
// ClientHello and stops is closed by the unauthenticated lifetime, and
// its slot is freed.
func TestProxyHalfOpenHandshakeExpires(t *testing.T) {
	h := newHarness(t)
	// Shorter than the server's 10 s handshake bound, so only the
	// unauthenticated lifetime can close it.
	h.handler.conns.setLifetime(200 * time.Millisecond)
	conn, err := net.Dial("tcp", h.broker.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A TLS record header announcing a handshake of 80 bytes, then nothing.
	conn.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x50, 0x01})
	wantClosed(t, conn, bufio.NewReader(conn), 5*time.Second, 0)
	waitFor(t, "the slot freed", func() bool {
		u, _ := h.unauthCounts()
		return u == 0
	})
}

// certFailHarness is a harness whose listener certificate always fails
// with canary-2, with the certificate log lines and a failing handshake.
func certFailHarness(t *testing.T) (h *harness, lines func() []string, handshake func()) {
	h = newHarness(t, func(cfg *Config) {
		cfg.Certificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("canary-2")
		}
	})
	lines = func() []string {
		var out []string
		for line := range strings.SplitSeq(h.errLog.String(), "\n") {
			if strings.Contains(line, "listener certificate") {
				out = append(out, line)
			}
		}
		return out
	}
	handshake = func() {
		t.Helper()
		if c, err := h.dialBroker(); err == nil {
			c.Close()
			t.Fatal("handshake without a certificate succeeded")
		}
	}
	return h, lines, handshake
}

// TestProxyCertificateErrorLogBounded: a failing listener certificate is
// logged once a minute, with the number of failures between lines.
func TestProxyCertificateErrorLogBounded(t *testing.T) {
	h, lines, handshake := certFailHarness(t)
	for range 3 {
		handshake()
	}
	if got := lines(); len(got) != 1 {
		t.Fatalf("certificate lines %q, want 1 after 3 failures", got)
	}
	h.clock.Advance(time.Minute)
	handshake()
	got := lines()
	if len(got) != 2 || !strings.Contains(got[1], "(2 more since the last line)") {
		t.Fatalf("certificate lines %q, want a second line counting 2 more", got)
	}
}

// TestProxyCertificateSkippedAtSummary: failures not logged are written
// with the next unaudited summary a minute on, even when no certificate
// failure follows.
func TestProxyCertificateSkippedAtSummary(t *testing.T) {
	h, lines, handshake := certFailHarness(t)
	for range 3 {
		handshake()
	}
	h.clock.Advance(time.Minute)
	// Not TLS at all: a handshake error that never asks a certificate.
	conn, err := net.Dial("tcp", h.broker.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte{0, 0, 0, 0, 0, 0, 0, 0})
	waitFor(t, "the skipped count", func() bool { return len(lines()) == 2 })
	if got := lines(); !strings.Contains(got[1], "(2 more since the last line)") {
		t.Fatalf("certificate lines %q, want a second line counting 2 more", got)
	}
}

// TestProxyCertificateSkippedAtClose: Close writes the failures not
// logged yet, and nothing when there are none.
func TestProxyCertificateSkippedAtClose(t *testing.T) {
	h, lines, handshake := certFailHarness(t)
	for range 3 {
		handshake()
	}
	h.handler.Close()
	got := lines()
	if len(got) != 2 || !strings.Contains(got[1], "(2 more since the last line)") {
		t.Fatalf("certificate lines %q, want a second line counting 2 more", got)
	}
	h.handler.Close()
	if got := lines(); len(got) != 2 {
		t.Fatalf("certificate lines %q after a second Close, want 2", got)
	}
}

// refusedHandshake makes a handshake the proxy refuses (an unknown ALPN
// protocol) and returns once the server closed the connection, which it
// does only after it logged, and so counted, the failure.
func (h *harness) refusedHandshake() {
	h.t.Helper()
	raw, err := net.Dial("tcp", h.broker.Listener.Addr().String())
	if err != nil {
		h.t.Fatal(err)
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{ServerName: proxyHost, RootCAs: h.proxyPool, NextProtos: []string{"canary-3"}})
	if err := c.Handshake(); err == nil {
		h.t.Fatal("handshake with an unknown ALPN protocol succeeded")
	}
	raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, raw); err != nil {
		h.t.Fatalf("the server did not close the connection: %v", err)
	}
}

// TestProxyCloseWritesPendingCounts: Close writes the unaudited denials
// counted since the last summary line, and nothing when there are none.
func TestProxyCloseWritesPendingCounts(t *testing.T) {
	h := newHarness(t)
	h.handler.Close()
	if got := h.unauditedLines(); len(got) != 0 {
		t.Fatalf("summary lines %q after Close with no denial, want none", got)
	}
	h.refusedHandshake()
	h.refusedHandshake()
	if got := h.unauditedLines(); len(got) != 1 {
		t.Fatalf("summary lines %q, want 1 within the minute", got)
	}
	h.handler.Close()
	got := h.unauditedLines()
	if len(got) != 2 || !strings.Contains(got[1], "1 unaudited denials") || !strings.Contains(got[1], ", tls-handshake 1)") {
		t.Fatalf("summary lines %q, want a second one with the held denial", got)
	}
	h.handler.Close()
	if got := h.unauditedLines(); len(got) != 2 {
		t.Fatalf("summary lines %q after a second Close, want 2", got)
	}
	if strings.Contains(h.errLog.String(), "canary-3") {
		t.Fatal("ErrorLog has the peer's ALPN text")
	}
}

// waitFor waits up to 5s for cond.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
