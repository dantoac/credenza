// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package apiclient is the client of credenza's network API: it enrolls
// a new key, signs every request with it (internal/sign) and pins the
// server's full public key, saved at enrollment, in place of a PKI.
package apiclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dantoac/credenza/internal/sign"
)

// DefaultUnlockHint is the unlock hint of a configuration that has none
// yet: what serve itself tells clients when it has no -unlock-hint.
const DefaultUnlockHint = "credenza serve"

// maxResponse is the largest response body read.
const maxResponse = 1 << 20

const (
	dialTimeout   = 10 * time.Second
	headerTimeout = 30 * time.Second
)

// ErrServerKeyChanged reports a server whose TLS key is not the one
// pinned at enrollment.
var ErrServerKeyChanged = errors.New("server key changed")

// APIError is an error answer of the API. Message is the server's text
// without its "credenza: " prefix; Pending is set for a key that waits
// for the owner's approval.
type APIError struct {
	Status  int
	Message string
	Pending bool
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("server answered %d %s", e.Status, http.StatusText(e.Status))
	}
	return e.Message
}

// UnreachableError reports a credenza that does not accept connections:
// it is stopped, or started and still waiting for its passphrase.
type UnreachableError struct {
	URL, Hint string
}

func (e *UnreachableError) Error() string {
	return "credenza at " + e.URL + " does not answer; it may be locked or stopped. On the credenza host: " + e.Hint
}

// Client sends signed requests to one credenza.
type Client struct {
	cfg      *Config
	base     string
	key      ed25519.PrivateKey
	serverFP string
	hc       *http.Client
	now      func() time.Time
}

// New returns a client for an enrolled configuration. WaitApproved fills
// cfg itself.
func New(cfg *Config) (*Client, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	base, _ := parseURL(cfg.URL)
	pinned, _ := cfg.serverKey()
	key, _ := cfg.privateKey()
	return &Client{
		cfg:      cfg,
		base:     base,
		key:      key,
		serverFP: sign.Fingerprint(pinned),
		hc:       httpClient(pinnedVerifier(base, pinned)),
		now:      time.Now,
	}, nil
}

// Do sends a request signed with the client's key to path, which starts
// with "/" and may carry a query. A non-nil in is sent as JSON. On a 2xx
// answer the body is decoded as JSON into out, or copied whole when out
// is a *[]byte; a nil out discards it. An error answer is an *APIError, a
// connection that cannot be made an *UnreachableError, and a server
// presenting another key ErrServerKeyChanged.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("API path %q does not start with /", path)
	}
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	req, err := newRequest(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if err := sign.Sign(req, body, c.key, c.serverFP, c.now()); err != nil {
		return err
	}
	return send(c.hc, req, c.base, c.hint(), out)
}

func (c *Client) hint() string {
	if c.cfg.UnlockHint != "" {
		return c.cfg.UnlockHint
	}
	return DefaultUnlockHint
}

// WaitApproved asks GET /v1/self every interval until the owner approves
// the key, then fills Name, ProxySecret, ProxyPort and UnlockHint of the
// client's configuration. It returns ctx's error when ctx ends first, and
// at once any error other than the pending or the busy answer.
func (c *Client) WaitApproved(ctx context.Context, every time.Duration) error {
	if every <= 0 {
		return errors.New("WaitApproved needs a positive interval")
	}
	t := time.NewTimer(every)
	defer t.Stop()
	for {
		var self struct {
			Name        string `json:"name"`
			ProxyPort   int    `json:"proxy_port"`
			ProxySecret string `json:"proxy_secret"`
			UnlockHint  string `json:"unlock_hint"`
		}
		err := c.Do(ctx, "GET", "/v1/self", nil, &self)
		if err == nil {
			if self.Name == "" {
				return errors.New("approved, but the server sent no client name")
			}
			c.cfg.Name, c.cfg.ProxyPort, c.cfg.ProxySecret, c.cfg.UnlockHint =
				self.Name, self.ProxyPort, self.ProxySecret, self.UnlockHint
			return nil
		}
		// A busy server (503) asks for a retry, like the pending answer.
		var apiErr *APIError
		if !errors.As(err, &apiErr) || !(apiErr.Pending || apiErr.Status == http.StatusServiceUnavailable) {
			return err
		}
		t.Reset(every)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Enroll creates a new client key and sends its public key to the
// credenza at rawURL. This first contact accepts the Ed25519 key the
// server presents and pins it in cfg.ServerKey; the owner compares
// serverFP with what credenza client approve shows. The returned cfg has
// no name yet: WaitApproved fills it.
func Enroll(ctx context.Context, rawURL string) (cfg *Config, serverFP, clientFP string, err error) {
	base, err := parseURL(rawURL)
	if err != nil {
		return nil, "", "", err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", "", err
	}
	var mu sync.Mutex
	var presented ed25519.PublicKey
	hc := httpClient(func(raw [][]byte, _ [][]*x509.Certificate) error {
		k, err := leafKey(raw)
		if err != nil {
			return err
		}
		mu.Lock()
		presented = k
		mu.Unlock()
		return nil
	})
	defer hc.CloseIdleConnections()
	body, err := json.Marshal(map[string]string{"key": base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		return nil, "", "", err
	}
	req, err := newRequest(ctx, "POST", base+"/v1/enroll", body)
	if err != nil {
		return nil, "", "", err
	}
	var res struct {
		Server string `json:"server"`
	}
	if err := send(hc, req, base, DefaultUnlockHint, &res); err != nil {
		return nil, "", "", err
	}
	mu.Lock()
	serverKey := presented
	mu.Unlock()
	if serverKey == nil {
		return nil, "", "", errors.New("the server presented no key")
	}
	serverFP = sign.Fingerprint(serverKey)
	if res.Server != serverFP {
		return nil, "", "", fmt.Errorf("the server's TLS key %s is not the key %q it names", serverFP, res.Server)
	}
	cfg = &Config{
		URL:       base,
		ServerKey: base64.StdEncoding.EncodeToString(serverKey),
		Key:       base64.StdEncoding.EncodeToString(key.Seed()),
	}
	return cfg, serverFP, sign.Fingerprint(pub), nil
}

type verifyFunc func(raw [][]byte, chains [][]*x509.Certificate) error

// httpClient returns an HTTP client for the API: TLS 1.3, no name or
// chain check (verify does the pinning), no session resumption, no proxy
// from the environment.
func httpClient(verify verifyFunc) *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: headerTimeout,
		TLSClientConfig: &tls.Config{
			MinVersion:            tls.VersionTLS13,
			InsecureSkipVerify:    true, // replaced by VerifyPeerCertificate
			VerifyPeerCertificate: verify,
		},
	}}
}

// pinnedVerifier accepts only a certificate whose key is pinned.
func pinnedVerifier(base string, pinned ed25519.PublicKey) verifyFunc {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		k, err := leafKey(raw)
		if err != nil {
			return err
		}
		if !k.Equal(pinned) {
			return fmt.Errorf("%w: credenza at %s presents key %s, pinned at enrollment %s",
				ErrServerKeyChanged, base, sign.Fingerprint(k), sign.Fingerprint(pinned))
		}
		return nil
	}
}

// leafKey is the Ed25519 key of the presented certificate.
func leafKey(raw [][]byte) (ed25519.PublicKey, error) {
	if len(raw) == 0 {
		return nil, errors.New("the server presented no certificate")
	}
	cert, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil, fmt.Errorf("server certificate: %w", err)
	}
	k, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the server's key is not Ed25519; it is not a credenza")
	}
	return k, nil
}

func newRequest(ctx context.Context, method, target string, body []byte) (*http.Request, error) {
	var rd io.Reader = http.NoBody
	if len(body) > 0 {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// send runs req and decodes the answer into out (see Client.Do).
func send(hc *http.Client, req *http.Request, base, hint string, out any) error {
	resp, err := hc.Do(req)
	if err != nil {
		return transportError(req.Context(), err, base, hint)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("credenza at %s: reading the answer: %w", base, err)
	}
	if len(raw) > maxResponse {
		return fmt.Errorf("credenza at %s: answer larger than %d bytes", base, maxResponse)
	}
	if resp.StatusCode/100 != 2 {
		return apiError(resp.StatusCode, raw)
	}
	switch o := out.(type) {
	case nil:
		return nil
	case *[]byte:
		*o = raw
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("credenza at %s: answer is not the expected JSON: %v", base, err)
	}
	return nil
}

func apiError(status int, raw []byte) error {
	var body struct {
		Error   string `json:"error"`
		Pending bool   `json:"pending"`
	}
	json.Unmarshal(raw, &body)
	msg := strings.Join(strings.Fields(strings.TrimPrefix(body.Error, "credenza: ")), " ")
	return &APIError{Status: status, Message: msg, Pending: body.Pending}
}

// transportError classifies an error of http.Client.Do.
func transportError(ctx context.Context, err error, base, hint string) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, ErrServerKeyChanged) {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return &UnreachableError{URL: base, Hint: hint}
	}
	return fmt.Errorf("credenza at %s: %w", base, err)
}
