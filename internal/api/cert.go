// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"strings"
	"time"
)

// certValidity is how long the self-signed API certificate is valid.
const certValidity = 10 // years

// Certificate returns a self-signed certificate for the server's identity
// key, CN "credenza", valid for ten years from now. Clients pin the full
// public key saved at enrollment and check no name, so the certificate
// only carries the key.
func Certificate(key ed25519.PrivateKey, now time.Time) (tls.Certificate, error) {
	if len(key) != ed25519.PrivateKeySize {
		return tls.Certificate{}, fmt.Errorf("credenza: identity key is %d bytes, want %d", len(key), ed25519.PrivateKeySize)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("credenza: certificate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "credenza"},
		NotBefore:             now,
		NotAfter:              now.AddDate(certValidity, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("credenza: certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("credenza: certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// handshakeErrorLog filters a failed TLS handshake from the network
// server's log: the error may quote the protocol names the peer offered.
// It is the API counterpart of the proxy's handshakeLog; the API keeps a
// fixed line instead of counting a deny.
type handshakeErrorLog struct{ next *log.Logger }

func (w handshakeErrorLog) Write(p []byte) (int, error) {
	if strings.HasPrefix(string(p), "http: TLS handshake error") {
		w.next.Print("credenza: api: TLS handshake failed")
		return len(p), nil
	}
	w.next.Print(string(p))
	return len(p), nil
}

// tlsConfig is the network listener's TLS configuration: TLS 1.3 only,
// HTTP/1.1 only, and no session tickets, so every connection does a full
// handshake with the pinned key.
func tlsConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{"http/1.1"},
	}
}
