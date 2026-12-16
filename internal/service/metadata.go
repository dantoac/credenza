// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/dantoac/credenza/internal/ca"
	"github.com/dantoac/credenza/internal/store"
)

// SecretRouting is the public part of a refresh profile that a client
// needs to route an agent's own refresh through the proxy: the agent
// refresh mode ("stub" or "deny"), the token URL and the path on its
// host that the proxy answers. Nothing else of the profile is public:
// not its client id, its extra members nor its lifetime rules.
type SecretRouting struct {
	AgentRefresh     string
	TokenURL         string
	AgentRefreshPath string
}

// routingOf returns the routing of sec: set only for a renewable secret
// whose profile exists, is valid and has an agent refresh mode and path.
// A static secret, or a renewable one whose profile does not intercept
// the agent's refresh, has none.
func routingOf(d *store.Data, sec store.Secret) *SecretRouting {
	if !sec.Renewable() {
		return nil
	}
	pr, ok := d.ProfileOf(sec.Profile)
	if !ok || pr.AgentRefresh == "" || pr.AgentRefreshPath == "" || pr.Validate() != nil {
		return nil
	}
	return &SecretRouting{AgentRefresh: pr.AgentRefresh, TokenURL: pr.TokenURL, AgentRefreshPath: pr.AgentRefreshPath}
}

// CAMetadata labels the two CAs a client trusts: the interception CA,
// which signs the intercepted hosts, and the proxy CA, which signs the
// proxy listener, with the name clients reach the proxy by. Generation
// is CAGeneration of the three, so a client sees any change of them.
type CAMetadata struct {
	Generation     string
	ProxyName      string
	InterceptionCA string
	ProxyCA        string
}

// CAMetadataOf checks and labels the CAs. Each PEM must be exactly one
// CA certificate with nothing else around it but white space, the proxy
// CA must carry the proxy CA common name and the interception CA must
// not, and the proxy name must be a valid proxy name. Anything else is an
// error: a server never publishes metadata it cannot vouch for.
func CAMetadataOf(interceptionPEM, proxyPEM []byte, proxyName string) (CAMetadata, error) {
	interception, err := oneCACert(interceptionPEM)
	if err != nil {
		return CAMetadata{}, fmt.Errorf("interception CA: %w", err)
	}
	proxy, err := oneCACert(proxyPEM)
	if err != nil {
		return CAMetadata{}, fmt.Errorf("proxy CA: %w", err)
	}
	if proxy.Subject.CommonName != ca.ProxyName || interception.Subject.CommonName == ca.ProxyName {
		return CAMetadata{}, errors.New("the proxy CA and the interception CA are not labeled by their common names")
	}
	if err := ca.ValidProxyName(proxyName); err != nil {
		return CAMetadata{}, err
	}
	return CAMetadata{
		Generation:     CAGeneration(string(interceptionPEM), string(proxyPEM), proxyName),
		ProxyName:      proxyName,
		InterceptionCA: string(interceptionPEM),
		ProxyCA:        string(proxyPEM),
	}, nil
}

// oneCACert parses b as exactly one PEM CERTIFICATE block that holds a
// CA certificate, with nothing but white space around it: b must be the
// standard encoding of its only block.
func oneCACert(b []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if !bytes.Equal(bytes.TrimSpace(pem.EncodeToMemory(block)), bytes.TrimSpace(b)) {
		return nil, errors.New("more than one PEM block or data around it")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("PEM block %q is not a certificate", block.Type)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return nil, errors.New("the certificate is not a CA")
	}
	return cert, nil
}

// CAGeneration is the lowercase hex SHA-256 over the interception CA PEM,
// the proxy CA PEM and the proxy name, in that order, each preceded by
// its length in bytes as an unsigned 64-bit big-endian integer. The
// length prefixes keep two different triples from hashing the same
// bytes. client/wire computes the same value.
func CAGeneration(interceptionPEM, proxyPEM, proxyName string) string {
	h := sha256.New()
	for _, f := range []string{interceptionPEM, proxyPEM, proxyName} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(f))))
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}
