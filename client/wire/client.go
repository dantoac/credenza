// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package wire is the client of credenza's network API: it enrolls
// a new key, signs every request with it (internal/sign) and pins the
// server's full public key, saved at enrollment, in place of a PKI.
package wire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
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

	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/sign"
)

// DefaultUnlockHint is the unlock hint of a configuration that has none
// yet: what serve itself tells clients when it has no -unlock-hint.
const DefaultUnlockHint = "credenza serve"

// maxResponse is the largest response body read.
const maxResponse = 1 << 20

// maxMessage, maxHint and maxCode bound, in bytes, the server texts kept:
// an error message or a warning, the unlock hint and an error code.
const (
	maxMessage = 512
	maxHint    = 256
	maxCode    = 64
)

const (
	dialTimeout   = 10 * time.Second
	headerTimeout = 30 * time.Second
)

// ErrServerKeyChanged reports a server whose TLS key is not the one
// pinned at enrollment.
var ErrServerKeyChanged = errors.New("server key changed")

// Codes of a 409 answer to a snapshot write or a host rekey (APIError.Code).
const (
	// CodeGeneration: the store moved on since the snapshot the write
	// names; read a new one and plan again.
	CodeGeneration = "generation"
	// CodeLeased: the plan changes a scope with a live lease. Reading again
	// does not help; publish the change under a new name.
	CodeLeased = "leased"
	// CodeForeign: the plan names a host client another principal created.
	// Reading again does not help; it is in Snapshot.ForeignHosts.
	CodeForeign = "foreign"
)

// APIError is an error answer of the API. Message is the server's text
// without its "credenza: " prefix; Pending is set for a key that waits
// for the owner's approval. Code is a stable word for a caller to act on,
// one of the Code constants, or empty when the answer has none.
type APIError struct {
	Status  int
	Message string
	Pending bool
	Code    string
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
	return fmt.Sprintf("credenza at %s: answer is not the expected JSON", e.URL)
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
		Code    string `json:"code"`
	}
	json.Unmarshal(raw, &body)
	msg := printable(strings.TrimPrefix(body.Error, "credenza: "), maxMessage)
	return &APIError{Status: status, Message: msg, Pending: body.Pending, Code: printable(body.Code, maxCode)}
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

// CAMetadata is the answer of GET /v1/ca/metadata: the interception CA,
// which signs the hosts the proxy intercepts, and the proxy CA, which
// signs the proxy listener, each as one PEM certificate under its own
// label, the name clients reach the proxy by, and the generation of the
// three (CAGeneration). A consumer that keeps the CAs compares
// generations to see a change.
type CAMetadata struct {
	Generation     string
	ProxyName      string
	InterceptionCA []byte
	ProxyCA        []byte
}

// caMetadataAnswer is the body of GET /v1/ca/metadata as sent; it is
// decoded strictly, so a member this client does not know fails closed.
type caMetadataAnswer struct {
	Generation     *string `json:"generation"`
	ProxyName      *string `json:"proxy_name"`
	InterceptionCA *string `json:"interception_ca"`
	ProxyCA        *string `json:"proxy_ca"`
}

// CAMetadata asks GET /v1/ca/metadata. The answer fails closed with a
// *BadAnswerError unless it has exactly its four members, each CA is
// exactly one PEM block holding a CA certificate and nothing else, so
// two blocks in all, the proxy CA has the proxy CA common name and the
// interception CA does not, the proxy name is a valid proxy name and the
// generation equals CAGeneration of what was sent.
func (c *Client) CAMetadata(ctx context.Context) (*CAMetadata, error) {
	var raw []byte
	if err := c.Do(ctx, http.MethodGet, "/v1/ca/metadata", nil, &raw); err != nil {
		return nil, err
	}
	m, err := checkCAMetadata(raw)
	if err != nil {
		return nil, &BadAnswerError{URL: c.base, Err: err}
	}
	return m, nil
}

func checkCAMetadata(raw []byte) (*CAMetadata, error) {
	var a caMetadataAnswer
	if err := jsonv2.Unmarshal(raw, &a, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, errors.New("the server sent CA metadata with a member this client does not know, or malformed")
	}
	if a.Generation == nil || a.ProxyName == nil || a.InterceptionCA == nil || a.ProxyCA == nil {
		return nil, errors.New("the server sent CA metadata without generation, proxy_name, interception_ca or proxy_ca")
	}
	interception, err := oneCACert([]byte(*a.InterceptionCA))
	if err != nil {
		return nil, fmt.Errorf("the server sent an interception CA that %w", err)
	}
	proxy, err := oneCACert([]byte(*a.ProxyCA))
	if err != nil {
		return nil, fmt.Errorf("the server sent a proxy CA that %w", err)
	}
	if proxy.Subject.CommonName != ca.ProxyName || interception.Subject.CommonName == ca.ProxyName {
		return nil, errors.New("the server sent CAs whose common names do not match their labels")
	}
	if err := ca.ValidProxyName(*a.ProxyName); err != nil {
		return nil, fmt.Errorf("the server sent a proxy name that is not valid: %v", err)
	}
	if *a.Generation != CAGeneration(*a.InterceptionCA, *a.ProxyCA, *a.ProxyName) {
		return nil, errors.New("the server sent a CA generation that does not match the CAs and the proxy name")
	}
	return &CAMetadata{
		Generation: *a.Generation, ProxyName: *a.ProxyName,
		InterceptionCA: []byte(*a.InterceptionCA), ProxyCA: []byte(*a.ProxyCA),
	}, nil
}

// oneCACert parses b as exactly one PEM CERTIFICATE block holding a CA
// certificate: b must be the standard encoding of that block, with
// nothing but white space around it.
func oneCACert(b []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("is not PEM")
	}
	if !bytes.Equal(bytes.TrimSpace(pem.EncodeToMemory(block)), bytes.TrimSpace(b)) {
		return nil, errors.New("is not exactly one PEM block")
	}
	if block.Type != "CERTIFICATE" {
		return nil, errors.New("is not a certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("does not parse as a certificate")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return nil, errors.New("is not a CA certificate")
	}
	return cert, nil
}

// CAGeneration is the generation of GET /v1/ca/metadata: the lowercase
// hex SHA-256 over the interception CA PEM, the proxy CA PEM and the
// proxy name, in that order, each preceded by its length in bytes as an
// unsigned 64-bit big-endian integer.
func CAGeneration(interceptionCA, proxyCA, proxyName string) string {
	h := sha256.New()
	for _, f := range []string{interceptionCA, proxyCA, proxyName} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(f))))
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}
