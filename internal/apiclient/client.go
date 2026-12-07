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
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/sign"
)

// DefaultUnlockHint is the unlock hint of a configuration that has none
// yet: what serve itself tells clients when it has no -unlock-hint.
const DefaultUnlockHint = "credenza serve"

// maxResponse is the largest response body read.
const maxResponse = 1 << 20

// maxMessage and maxHint bound, in bytes, the server texts kept: an
// error message and the unlock hint.
const (
	maxMessage = 512
	maxHint    = 256
)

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

// BadAnswerError reports a 2xx answer whose body is not the expected
// JSON: the server answered, so this is not a transport failure.
type BadAnswerError struct {
	URL string
	Err error
}

func (e *BadAnswerError) Error() string {
	return fmt.Sprintf("credenza at %s: answer is not the expected JSON: %v", e.URL, e.Err)
}

func (e *BadAnswerError) Unwrap() error { return e.Err }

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
	_, err = send(c.hc, req, c.base, c.hint(), out)
	return err
}

func (c *Client) hint() string {
	if c.cfg.UnlockHint != "" {
		return c.cfg.UnlockHint
	}
	return DefaultUnlockHint
}

// WaitApproved asks GET /v1/self every interval until the owner approves
// the key, then fills Name, ProxySecret, ProxyPort and UnlockHint of the
// client's configuration. It keeps asking through the pending and the
// busy answer and through network failures (a dropped connection, a
// timeout, a credenza restarting), and returns at once any other error
// answer, a changed server key, a 2xx answer that does not decode and an
// approval that is not valid. A non-nil failing is called once, at the
// first network failure, with a short cause that holds no secret. When ctx ends first it returns a
// *WaitEndedError, which matches ctx's error and carries the network
// failure of the last attempt if that one failed.
func (c *Client) WaitApproved(ctx context.Context, every time.Duration, failing func(cause string)) error {
	if every <= 0 {
		return errors.New("WaitApproved needs a positive interval")
	}
	t := time.NewTimer(every)
	defer t.Stop()
	var last error
	noted := false
	for {
		var self struct {
			Name        string `json:"name"`
			ProxyPort   int    `json:"proxy_port"`
			ProxySecret string `json:"proxy_secret"`
			UnlockHint  string `json:"unlock_hint"`
		}
		err := c.Do(ctx, "GET", "/v1/self", nil, &self)
		var apiErr *APIError
		var bad *BadAnswerError
		switch {
		case err == nil:
			if err := checkApproval(self.Name, self.ProxySecret, self.ProxyPort); err != nil {
				return err
			}
			c.cfg.Name, c.cfg.ProxyPort, c.cfg.ProxySecret = self.Name, self.ProxyPort, self.ProxySecret
			c.cfg.UnlockHint = printable(self.UnlockHint, maxHint)
			return nil
		case errors.As(err, &apiErr):
			// A busy server (503) asks for a retry, like the pending
			// answer; every refusal is another error answer.
			if !apiErr.Pending && apiErr.Status != http.StatusServiceUnavailable {
				return err
			}
			last = nil
		case errors.Is(err, ErrServerKeyChanged):
			return err
		case errors.As(err, &bad):
			return err
		case ctx.Err() != nil:
			return waitEnded(ctx, last)
		default:
			if failing != nil && !noted {
				noted = true
				failing(shortCause(err))
			}
			last = err
		}
		t.Reset(every)
		select {
		case <-ctx.Done():
			return waitEnded(ctx, last)
		case <-t.C:
		}
	}
}

// WaitEndedError is WaitApproved's error when its context ends first.
// Err is the context's error; Last is the network failure of the last
// attempt, or nil when that attempt got an answer.
type WaitEndedError struct {
	Err, Last error
}

func (e *WaitEndedError) Error() string {
	if e.Last == nil {
		return e.Err.Error()
	}
	return e.Err.Error() + "; last attempt: " + e.Last.Error()
}

func (e *WaitEndedError) Unwrap() []error {
	if e.Last == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.Last}
}

// waitEnded is WaitApproved's error when ctx ends.
func waitEnded(ctx context.Context, last error) error {
	return &WaitEndedError{Err: ctx.Err(), Last: last}
}

// shortCause is a network failure of WaitApproved in a few words: "no
// answer" for a credenza that refuses connections, else the error without
// the URL the caller already names.
func shortCause(err error) string {
	if errors.As(err, new(*UnreachableError)) {
		return "no answer"
	}
	if inner := errors.Unwrap(err); inner != nil {
		err = inner
	}
	return printable(err.Error(), 120)
}

// checkApproval checks what GET /v1/self sends to an approved client.
func checkApproval(name, proxySecret string, proxyPort int) error {
	if !client.ValidName(name) {
		return fmt.Errorf("approved, but the server sent the client name %q, which is not valid", printable(name, 80))
	}
	if proxySecret == "" {
		return errors.New("approved, but the server sent no proxy secret")
	}
	if proxyPort < 1 || proxyPort > 65535 {
		return fmt.Errorf("approved, but the server sent the proxy port %d, outside 1-65535", proxyPort)
	}
	return nil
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
	// Any Ed25519 key is accepted here; the one pinned is read from the
	// connection that answered.
	hc := httpClient(func(cs tls.ConnectionState) error {
		_, err := leafKey(cs.PeerCertificates)
		return err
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
	cs, err := send(hc, req, base, DefaultUnlockHint, &res)
	if err != nil {
		return nil, "", "", err
	}
	if cs == nil {
		return nil, "", "", errors.New("the server presented no key")
	}
	serverKey, err := leafKey(cs.PeerCertificates)
	if err != nil {
		return nil, "", "", err
	}
	serverFP = sign.Fingerprint(serverKey)
	if res.Server != serverFP {
		return nil, "", "", fmt.Errorf("the server's TLS key %s is not the key %q it names", serverFP, printable(res.Server, 80))
	}
	cfg = &Config{
		URL:       base,
		ServerKey: base64.StdEncoding.EncodeToString(serverKey),
		Key:       base64.StdEncoding.EncodeToString(key.Seed()),
	}
	return cfg, serverFP, sign.Fingerprint(pub), nil
}

type verifyFunc func(tls.ConnectionState) error

// httpClient returns an HTTP client for the API: TLS 1.3, no name or
// chain check (verify does the pinning, in VerifyConnection, which runs
// on every handshake, resumed or not), no session resumption, no proxy
// from the environment, no redirects: a redirect is an error answer.
func httpClient(verify verifyFunc) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
			TLSHandshakeTimeout:   dialTimeout,
			ResponseHeaderTimeout: headerTimeout,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, // replaced by VerifyConnection
				VerifyConnection:   verify,
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// pinnedVerifier accepts only a certificate whose key is pinned. Any
// other certificate, an unusable one included, is ErrServerKeyChanged.
func pinnedVerifier(base string, pinned ed25519.PublicKey) verifyFunc {
	return func(cs tls.ConnectionState) error {
		k, err := leafKey(cs.PeerCertificates)
		if err != nil {
			return fmt.Errorf("%w: credenza at %s: %v; pinned at enrollment %s",
				ErrServerKeyChanged, base, err, sign.Fingerprint(pinned))
		}
		if !k.Equal(pinned) {
			return fmt.Errorf("%w: credenza at %s presents key %s, pinned at enrollment %s",
				ErrServerKeyChanged, base, sign.Fingerprint(k), sign.Fingerprint(pinned))
		}
		return nil
	}
}

// leafKey is the Ed25519 key of the presented certificate.
func leafKey(certs []*x509.Certificate) (ed25519.PublicKey, error) {
	if len(certs) == 0 {
		return nil, errors.New("the server presented no certificate")
	}
	k, ok := certs[0].PublicKey.(ed25519.PublicKey)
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

// send runs req and decodes the answer into out (see Client.Do). It
// returns the TLS state of the connection that answered.
func send(hc *http.Client, req *http.Request, base, hint string, out any) (*tls.ConnectionState, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, transportError(req.Context(), err, base, hint)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("credenza at %s: reading the answer: %w", base, err)
	}
	if len(raw) > maxResponse {
		return nil, fmt.Errorf("credenza at %s: answer larger than %d bytes", base, maxResponse)
	}
	if resp.StatusCode/100 != 2 {
		return nil, apiError(resp.StatusCode, raw)
	}
	switch o := out.(type) {
	case nil:
		return resp.TLS, nil
	case *[]byte:
		*o = raw
		return resp.TLS, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, &BadAnswerError{URL: base, Err: err}
	}
	return resp.TLS, nil
}

func apiError(status int, raw []byte) error {
	var body struct {
		Error   string `json:"error"`
		Pending bool   `json:"pending"`
	}
	json.Unmarshal(raw, &body)
	msg := printable(strings.TrimPrefix(body.Error, "credenza: "), maxMessage)
	return &APIError{Status: status, Message: msg, Pending: body.Pending}
}

// printable makes a server text safe to print: white space becomes one
// space, other characters that are not printable are dropped, and the
// result is cut to at most max bytes, ending in "..." when cut.
func printable(s string, max int) string {
	s = strings.Join(strings.FieldsFunc(s, unicode.IsSpace), " ")
	var b strings.Builder
	for _, r := range s {
		if r != utf8.RuneError && unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) <= max {
		return out
	}
	cut := max - len("...")
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return out[:cut] + "..."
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
	// A name that does not resolve is reported as such, not as a locked
	// or stopped credenza.
	var dnsErr *net.DNSError
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" && !errors.As(err, &dnsErr) {
		return &UnreachableError{URL: base, Hint: hint}
	}
	return fmt.Errorf("credenza at %s: %w", base, err)
}
