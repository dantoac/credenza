// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package ca creates the credenza CA and issues the per-host leaf certificates
// the proxy presents when it intercepts a CONNECT tunnel. It also creates
// the proxy CA, which signs the certificate of the proxy listener itself.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultName is the CA common name when ca init gets no -name.
	DefaultName = "credenza CA"
	// MaxNameLen is ub-common-name, the upper bound RFC 5280 (appendix A.1) sets on a common name.
	MaxNameLen   = 64
	caValidYears = 10
	backdate     = time.Hour
	leafValidity = 7 * 24 * time.Hour
	leafRenewal  = 24 * time.Hour
)

var nameConstraintsOID = asn1.ObjectIdentifier{2, 5, 29, 30}

// ErrNoNameConstraints means the CA has no name constraints to extend.
var ErrNoNameConstraints = errors.New("CA has no name constraints; nothing to add")

// New creates an ECDSA P-256 CA: CN name (see ValidName), NotBefore now-1h, NotAfter now+10y,
// IsCA, BasicConstraintsValid, MaxPathLenZero, KeyUsageCertSign|KeyUsageCRLSign,
// ExtKeyUsage ServerAuth (verifiers that check EKU along the chain refuse
// a leaf for any other purpose). With domains non-empty:
// PermittedDNSDomains = domains, ExcludedIPRanges = every IPv4 and IPv6
// address, PermittedDNSDomainsCritical = true. RFC 5280 4.2.1.10: a
// constraint applies only to its own name form, so DNS constraints alone
// would let the key sign a leaf for an IP address. Without domains the CA
// has no name constraints extension: it is the fallback for a client that
// rejects one.
func New(name string, domains []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	if err := ValidName(name); err != nil {
		return nil, nil, err
	}
	for _, d := range domains {
		// An empty constraint matches every name, which would silently
		// turn a constrained CA into an unconstrained one.
		if d == "" {
			return nil, nil, errors.New("CA name constraint domain is empty")
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.AddDate(caValidYears, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(domains) > 0 {
		tmpl.PermittedDNSDomains = append([]string(nil), domains...)
		tmpl.ExcludedIPRanges = []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
		tmpl.PermittedDNSDomainsCritical = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("encode CA key: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// ValidName reports why name cannot be a CA common name: it must be valid
// UTF-8, 1 to MaxNameLen characters, without control characters and without
// leading or trailing spaces. The name is a label for people reading the
// certificate (trust store listings, openssl x509 -subject); nothing checks
// it when a CA is loaded, so a CA created with any name keeps working.
func ValidName(name string) error {
	switch {
	case name == "":
		return errors.New("CA name is empty")
	case !utf8.ValidString(name):
		return errors.New("CA name is not valid UTF-8")
	case utf8.RuneCountInString(name) > MaxNameLen:
		return fmt.Errorf("CA name is longer than %d characters", MaxNameLen)
	case strings.TrimSpace(name) != name:
		return errors.New("CA name starts or ends with a space")
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return errors.New("CA name has a control character")
	}
	return nil
}

// CA is a loaded CA that issues and caches leaf certificates.
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

// Load parses the CA certificate and its PKCS#8 key, and checks that the
// certificate is a CA and that the key belongs to it. Errors never quote
// key material.
func Load(certPEM, keyPEM []byte, now func() time.Time) (*CA, error) {
	if now == nil {
		return nil, errors.New("CA clock is nil")
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New("CA certificate is not a CERTIFICATE PEM block")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("certificate is not a signing CA")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil || kb.Type != "PRIVATE KEY" {
		return nil, errors.New("CA key is not a PRIVATE KEY PEM block")
	}
	// The parse error is dropped: it may describe the key bytes.
	parsed, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, errors.New("CA key is not a valid PKCS#8 key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("CA key is not an ECDSA key")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !key.PublicKey.Equal(pub) {
		return nil, errors.New("CA key does not match the CA certificate")
	}
	return &CA{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(cb), // only the first block, never trailing data
		now:     now,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

// CertPEM returns the CA certificate in PEM form.
func (c *CA) CertPEM() []byte {
	return append([]byte(nil), c.certPEM...)
}

// Domains returns a copy of the CA's permitted DNS name constraints.
func (c *CA) Domains() []string {
	return slices.Clone(c.cert.PermittedDNSDomains)
}

// Reissue extends a constrained CA's permitted DNS domains using its
// existing subject, key and validity period.
func Reissue(certPEM, keyPEM []byte, add []string, now time.Time) ([]byte, error) {
	c, err := Load(certPEM, keyPEM, func() time.Time { return now })
	if err != nil {
		return nil, err
	}
	reissued, err := c.reissue(add)
	if err != nil {
		return nil, err
	}
	return reissued.CertPEM(), nil
}

func (c *CA) reissue(add []string) (*CA, error) {
	tmpl := *c.cert
	// Preserve the original extensions except the name constraints, which
	// CreateCertificate rebuilds from the template's constraint fields.
	hasConstraints := false
	for _, ext := range c.cert.Extensions {
		if ext.Id.Equal(nameConstraintsOID) {
			hasConstraints = true
			continue
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, ext)
	}
	if !hasConstraints {
		return nil, ErrNoNameConstraints
	}
	tmpl.PermittedDNSDomains = nil
	seen := make(map[string]bool, len(c.cert.PermittedDNSDomains)+len(add))
	for _, domains := range [][]string{c.cert.PermittedDNSDomains, add} {
		for _, domain := range domains {
			if domain == "" {
				return nil, errors.New("CA name constraint domain is empty")
			}
			name := strings.ToLower(domain)
			if !seen[name] {
				seen[name] = true
				tmpl.PermittedDNSDomains = append(tmpl.PermittedDNSDomains, domain)
			}
		}
	}
	for tmpl.SerialNumber.Cmp(c.cert.SerialNumber) == 0 {
		serial, err := newSerial()
		if err != nil {
			return nil, err
		}
		tmpl.SerialNumber = serial
	}
	tmpl.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &c.key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("reissue CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse reissued CA certificate: %w", err)
	}
	return &CA{
		cert:    cert,
		key:     c.key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		now:     c.now,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

// Live holds a CA that readers can use while a new certificate is saved.
type Live struct {
	current atomic.Pointer[CA]
	mu      sync.Mutex // serializes reissue, save and publication
}

// NewLive publishes the initial CA.
func NewLive(c *CA) *Live {
	l := &Live{}
	l.current.Store(c)
	return l
}

// Get returns the currently published CA.
func (l *Live) Get() *CA { return l.current.Load() }

// CheckHost checks host against the currently published CA.
func (l *Live) CheckHost(host string) error { return l.Get().CheckHost(host) }

// CertPEM returns the currently published CA certificate.
func (l *Live) CertPEM() []byte { return l.Get().CertPEM() }

// Leaf returns a leaf from the currently published CA.
func (l *Live) Leaf(host string) (*tls.Certificate, error) { return l.Get().Leaf(host) }

// AddDomain reissues the CA and publishes it once save succeeds.
func (l *Live) AddDomain(domain string, save func(certPEM []byte) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	current := l.Get()
	reissued, err := current.reissue([]string{domain})
	if err != nil {
		return err
	}
	if err := save(reissued.CertPEM()); err != nil {
		return err
	}
	l.current.Store(reissued)
	return nil
}

// Leaf returns a cached ECDSA P-256 leaf for host (SAN DNS host, ExtKeyUsageServerAuth,
// NotBefore now-1h, NotAfter now+7d), issuing a new one when less than 24h remain.
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	if host == "" {
		return nil, errors.New("leaf host is empty")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cached(host, []string{host})
}

// cached returns the leaf cached under key, issuing one for names when
// there is none, its NotBefore is ahead of the clock or less than 24h of
// it remain. c.mu must be held.
func (c *CA) cached(key string, names []string) (*tls.Certificate, error) {
	now := c.now()
	// A clock stepped back before NotBefore (a host without an RTC, such as a Raspberry Pi) also reissues.
	if cert, ok := c.cache[key]; ok && !now.Before(cert.Leaf.NotBefore) && cert.Leaf.NotAfter.Sub(now) >= leafRenewal {
		return cert, nil
	}
	cert, err := c.issue(names, now)
	if err != nil {
		return nil, err
	}
	c.cache[key] = cert
	return cert, nil
}

func (c *CA) issue(names []string, now time.Time) (*tls.Certificate, error) {
	host := strings.Join(names, ",")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	// No Subject: the SAN alone names the host, and Go marks it critical
	// as RFC 5280 requires. A CN would also cap the host at 64 bytes.
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		DNSNames:              slices.Clone(names),
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(leafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("create leaf for %s: %w", host, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse leaf for %s: %w", host, err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

// CheckHost issues Leaf(host) and runs x509 Verify on it with Roots = the CA
// alone, DNSName = host, KeyUsages ServerAuth. A host outside the CA's name
// constraints fails here, at serve start or at mint, instead of at the client.
func (c *CA) CheckHost(host string) error {
	cert, err := c.Leaf(host)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.cert)
	_, err = cert.Leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		DNSName:     host,
		CurrentTime: c.now(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("CA cannot serve %s: %w", host, err)
	}
	return nil
}

// newSerial returns a random 128-bit serial number. RFC 5280 requires it
// positive and at most 20 octets; 128 bits encode in at most 17.
func newSerial() (*big.Int, error) {
	b := make([]byte, 16)
	for {
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("generate serial: %w", err)
		}
		if serial := new(big.Int).SetBytes(b); serial.Sign() > 0 {
			return serial, nil
		}
	}
}
