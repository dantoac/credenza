// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/store"
)

// storedProxyCA is the proxy CA certificate in the store of dir.
func storedProxyCA(t *testing.T, dir string) *x509.Certificate {
	t.Helper()
	d, err := store.Load(filepath.Join(dir, "store.enc"), pass)
	if err != nil {
		t.Fatal(err)
	}
	if d.ProxyCA == nil {
		t.Fatal("store has no proxy CA")
	}
	b, _ := pem.Decode([]byte(d.ProxyCA.CertPEM))
	if b == nil {
		t.Fatal("proxy CA is not PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// proxyCAEvents are the audit events of dir about the proxy CA.
func proxyCAEvents(t *testing.T, dir string) []audit.Event {
	t.Helper()
	var out []audit.Event
	for line := range strings.SplitSeq(strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.log"))), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Event == "ca" && strings.HasPrefix(ev.Reason, "proxy-ca") {
			out = append(out, ev)
		}
	}
	return out
}

// TestServeProxyNameChangeReissues: the first serve creates the proxy CA
// for localhost; the same list keeps it; a new list creates a new proxy
// CA for the new names, and each creation is audited.
func TestServeProxyNameChangeReissues(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}
	first := storedProxyCA(t, dir)
	if !slices.Equal(first.PermittedDNSDomains, []string{"localhost"}) {
		t.Fatalf("default proxy CA permits %q, want localhost", first.PermittedDNSDomains)
	}
	if ev := proxyCAEvents(t, dir); len(ev) != 1 || ev[0].Actor != "owner" || ev[0].Decision != "allow" || ev[0].Reason != "proxy-ca new" {
		t.Fatalf("audit %+v, want one proxy-ca new event", ev)
	}

	s = startServe(t, dir)
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}
	if again := storedProxyCA(t, dir); !again.Equal(first) {
		t.Fatal("the same -proxy-name list changed the proxy CA")
	}
	if ev := proxyCAEvents(t, dir); len(ev) != 1 {
		t.Fatalf("audit has %d proxy CA events after a restart with the same names, want 1", len(ev))
	}

	args := append(serveArgs(dir), "-proxy-name", "credenza-host", "-proxy-name", "localhost", "-self-proxy-name", "localhost")
	s = launchArgs(t, args, newServeIO(pass, time.Now))
	if code := s.stop(); code != 0 {
		t.Fatalf("stop: exit %d", code)
	}
	next := storedProxyCA(t, dir)
	if next.Equal(first) || !slices.Equal(next.PermittedDNSDomains, []string{"credenza-host", "localhost"}) {
		t.Fatalf("proxy CA after the change permits %q (new %v), want a new CA for credenza-host and localhost",
			next.PermittedDNSDomains, !next.Equal(first))
	}
	ev := proxyCAEvents(t, dir)
	if len(ev) != 2 || ev[1].Reason != "proxy-ca reissue" || !strings.Contains(ev[1].Diff, "+ proxy-name credenza-host") ||
		strings.Contains(ev[1].Diff, "localhost") {
		t.Fatalf("audit %+v, want a proxy-ca reissue event adding credenza-host", ev)
	}
}

// TestServeProxyNameRejectsIP: -proxy-name takes DNS names only; an IP
// address or a bad name is a usage error before the passphrase.
func TestServeProxyNameRejectsIP(t *testing.T) {
	dir := setupDir(t)
	for _, v := range []string{"192.0.2.1", "::1", "[::1]", "Bad_Name", ""} {
		args := append(serveArgs(dir), "-proxy-name", v)
		sio := newServeIO(pass, time.Now)
		if got := run(context.Background(), args, sio.env); got != 2 {
			t.Fatalf("-proxy-name %q: exit %d, want 2; stderr %q", v, got, sio.errb)
		}
		assertOneLine(t, sio.errb.String())
		if !strings.Contains(sio.errb.String(), "invalid -proxy-name") {
			t.Fatalf("-proxy-name %q: stderr %q does not name the flag", v, sio.errb)
		}
		if n := sio.prompts.Load(); n != 0 {
			t.Fatalf("-proxy-name %q: prompted %d times", v, n)
		}
	}
	assertNotExist(t, filepath.Join(dir, "run"))
}

// TestCheckProxyNames: a proxy CA that cannot sign for a -proxy-name fails
// with a fixed message naming it; one that can passes.
func TestCheckProxyNames(t *testing.T) {
	certPEM, keyPEM, err := ca.NewProxy([]string{"localhost"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Load(certPEM, keyPEM, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkProxyNames(c, []string{"localhost"}); err != nil {
		t.Fatalf("covered name: %v", err)
	}
	err = checkProxyNames(c, []string{"localhost", "credenza-host"})
	if err == nil || err.Error() != "the proxy CA does not cover -proxy-name credenza-host" {
		t.Fatalf("uncovered name: %v", err)
	}
}
