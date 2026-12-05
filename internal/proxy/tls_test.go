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
	io.WriteString(conn, withProxyAuth(h, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n"))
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

	_, _, resp := h.rawConnect("api.github.com:443", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT over TLS: status %d, want 200", resp.StatusCode)
	}
}

// TestProxyListener407OverTLS: a CONNECT without Proxy-Authorization gets
// a 407 with Proxy-Authenticate inside TLS, and the same connection then
// authenticates, as git does.
func TestProxyListener407OverTLS(t *testing.T) {
	h := newHarness(t)
	conn, br, resp := h.rawConnectAs("", "api.github.com:443", "")
	if _, ok := conn.(*tls.Conn); !ok {
		t.Fatalf("connection is %T, want *tls.Conn", conn)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") != `Basic realm="credenza"` || resp.Close {
		t.Fatalf("status %d Proxy-Authenticate %q close %v, want 407, a Basic challenge, connection kept",
			resp.StatusCode, resp.Header.Get("Proxy-Authenticate"), resp.Close)
	}
	fmt.Fprintf(conn, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n%s\r\n", h.proxyAuthLine("laptop"))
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
		t.Errorf("ErrorLog %q, want one count line with tls 1 and no peer text", log)
	}
}

// TestProxyCloseClientTLS: CloseClient ends a client's tunnel over the
// TLS listener.
func TestProxyCloseClientTLS(t *testing.T) {
	h := newHarness(t)
	conn, br, resp := h.rawConnect("api.github.com:443", "")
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

// TestProxyCertificateErrorLogBounded: a failing listener certificate is
// logged once a minute, with the number of failures between lines.
func TestProxyCertificateErrorLogBounded(t *testing.T) {
	h := newHarness(t, func(cfg *Config) {
		cfg.Certificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("canary-2")
		}
	})
	lines := func() []string {
		var out []string
		for line := range strings.SplitSeq(h.errLog.String(), "\n") {
			if strings.Contains(line, "listener certificate") {
				out = append(out, line)
			}
		}
		return out
	}
	handshake := func() {
		t.Helper()
		if c, err := h.dialBroker(); err == nil {
			c.Close()
			t.Fatal("handshake without a certificate succeeded")
		}
	}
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
