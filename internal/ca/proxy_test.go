// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"testing"
	"time"
)

func newProxyCA(t *testing.T, names []string, now func() time.Time) (*CA, *x509.Certificate) {
	t.Helper()
	certPEM, keyPEM, err := NewProxy(names, now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(certPEM, keyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c, cert
}

// TestProxyCACoversOnlyProxyNames: the proxy CA is constrained to the
// proxy names, excludes every IP address, cannot sign a host the proxy
// intercepts, and its server leaf carries the proxy names as DNS SANs only.
func TestProxyCACoversOnlyProxyNames(t *testing.T) {
	now := func() time.Time { return testNow }
	names := []string{"localhost", "credenza-host"}
	c, cert := newProxyCA(t, names, now)

	if cert.Subject.CommonName != ProxyName || !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero {
		t.Errorf("CA subject %q IsCA %v pathlen %d zero %v", cert.Subject.CommonName, cert.IsCA, cert.MaxPathLen, cert.MaxPathLenZero)
	}
	if !slices.Equal(cert.PermittedDNSDomains, names) || !cert.PermittedDNSDomainsCritical {
		t.Errorf("permitted %v critical %v, want %v critical", cert.PermittedDNSDomains, cert.PermittedDNSDomainsCritical, names)
	}
	var excluded []string
	for _, r := range cert.ExcludedIPRanges {
		excluded = append(excluded, r.String())
	}
	if !slices.Equal(excluded, []string{"0.0.0.0/0", "::/0"}) || len(cert.PermittedIPRanges) != 0 {
		t.Errorf("IP ranges permitted %v excluded %q, want 0.0.0.0/0 and ::/0 excluded", cert.PermittedIPRanges, excluded)
	}
	// A leaf the proxy CA key signs for an intercepted host fails on the
	// name constraint, not on its SAN.
	stray, err := c.ServerLeaf([]string{"api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	_, err = stray.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "api.example.com", CurrentTime: testNow})
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.CANotAuthorizedForThisName {
		t.Errorf("leaf for an intercepted host: %v, want CANotAuthorizedForThisName", err)
	}
	if err := c.CheckHost("api.example.com"); err == nil {
		t.Error("the proxy CA signs a leaf for an intercepted host")
	}

	leaf, err := c.ServerLeaf(names)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(leaf.Leaf.DNSNames, names) || len(leaf.Leaf.IPAddresses) != 0 || len(leaf.Leaf.URIs) != 0 || len(leaf.Leaf.EmailAddresses) != 0 {
		t.Errorf("leaf SANs DNS %v IP %v, want DNS %v only", leaf.Leaf.DNSNames, leaf.Leaf.IPAddresses, names)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, n := range names {
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: n, CurrentTime: testNow,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Errorf("leaf does not verify for %s: %v", n, err)
		}
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.com", CurrentTime: testNow}); err == nil {
		t.Error("leaf verifies for a name outside the proxy names")
	}
	if again, err := c.ServerLeaf(names); err != nil || again != leaf {
		t.Errorf("ServerLeaf not cached: %v", err)
	}
}

// TestServerLeafRenewed: the proxy leaf is reissued when less than a day
// of it remains.
func TestServerLeafRenewed(t *testing.T) {
	clock := &fakeClock{t: testNow}
	c, _ := newProxyCA(t, []string{"localhost"}, clock.now)
	first, err := c.ServerLeaf([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	clock.advance(leafValidity - leafRenewal + time.Minute)
	second, err := c.ServerLeaf([]string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Error("ServerLeaf kept a leaf with less than a day left")
	}
}

func TestNewProxyRejectsBadNames(t *testing.T) {
	for _, names := range [][]string{nil, {""}, {"192.0.2.1"}, {"::1"}, {"localhost", "192.0.2.1"}, {"-bad"}, {"bad_name"}, {"a..b"}} {
		if _, _, err := NewProxy(names, testNow); err == nil {
			t.Errorf("NewProxy(%q) = nil error", names)
		}
	}
}

func TestValidProxyName(t *testing.T) {
	for _, ok := range []string{"localhost", "credenza-host", "credenza-host.example.com", "worker-1.example.com"} {
		if err := ValidProxyName(ok); err != nil {
			t.Errorf("ValidProxyName(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "192.0.2.1", "::1", "[::1]", "127.0.0.1", "Localhost", "a..b", ".example.com", "example.com.",
		"-x.example.com", "x-.example.com", "under_score", "example.123", "*.example.com", string(make([]byte, 254))} {
		if err := ValidProxyName(bad); err == nil {
			t.Errorf("ValidProxyName(%q) = nil", bad)
		}
	}
}
