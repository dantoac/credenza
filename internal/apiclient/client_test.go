// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package apiclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/dantoac/credenza/internal/api"
	"github.com/dantoac/credenza/internal/sign"
)

// Placeholder values; none imitates a real credential format.
const (
	proxySecret = "EXAMPLE-NOT-A-SECRET-PROXY-1"
	exampleHint = "ssh credenza-host credenza serve"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func pubOf(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

// fakeServer is a TLS server with the certificate of identity, as serve
// presents it. handle gets the request and its body.
type fakeServer struct {
	url      string
	identity ed25519.PrivateKey
}

func newFakeServer(t *testing.T, identity ed25519.PrivateKey, handle func(w http.ResponseWriter, r *http.Request, body []byte)) *fakeServer {
	t.Helper()
	cert, err := api.Certificate(identity, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		handle(w, r, body)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &fakeServer{url: srv.URL, identity: identity}
}

// verifier checks the request signatures of one client key, as serve does.
type verifier struct {
	client   ed25519.PublicKey
	serverFP string
	nonces   *sign.NonceCache
}

func (v *verifier) check(r *http.Request, body []byte) error {
	_, err := sign.Verify(r, body, func(string) (ed25519.PublicKey, bool) { return v.client, true },
		v.serverFP, time.Now(), v.nonces)
	return err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// testConfig is an enrolled configuration for a server whose key is
// serverPub, with a new client key.
func testConfig(t *testing.T, url string, serverPub ed25519.PublicKey) (*Config, ed25519.PrivateKey) {
	t.Helper()
	key := newKey(t)
	return &Config{
		URL:       url,
		ServerKey: base64.StdEncoding.EncodeToString(serverPub),
		Key:       base64.StdEncoding.EncodeToString(key.Seed()),
	}, key
}

func TestPinnedKeyMismatch(t *testing.T) {
	pinned := newKey(t)
	var hits atomic.Int32
	srv := newFakeServer(t, newKey(t), func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		hits.Add(1)
		writeJSON(w, http.StatusOK, map[string]string{})
	})
	cfg, _ := testConfig(t, srv.url, pubOf(pinned))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Do(context.Background(), "GET", "/v1/self", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "server key changed") {
		t.Fatalf("Do = %v, want server key changed", err)
	}
	if !errors.Is(err, ErrServerKeyChanged) {
		t.Fatalf("Do = %v, want ErrServerKeyChanged", err)
	}
	var unreachable *UnreachableError
	if errors.As(err, &unreachable) {
		t.Fatalf("Do = %v, a changed key is not unreachable", err)
	}
	for _, fp := range []string{sign.Fingerprint(pubOf(pinned)), sign.Fingerprint(pubOf(srv.identity))} {
		if !strings.Contains(err.Error(), fp) {
			t.Fatalf("Do = %v, want fingerprint %s", err, fp)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("server got %d requests through a changed key", n)
	}
}

func TestDoSignsAndDecodes(t *testing.T) {
	identity := newKey(t)
	v := &verifier{serverFP: sign.Fingerprint(pubOf(identity)), nonces: sign.NewNonceCache(16)}
	srv := newFakeServer(t, identity, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if err := v.check(r, body); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenza: " + err.Error()})
			return
		}
		switch r.URL.Path {
		case "/v1/leases":
			var in map[string]string
			if err := json.Unmarshal(body, &in); err != nil || r.Header.Get("Content-Type") != "application/json" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "credenza: bad body"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"scope": in["scope"]})
		case "/v1/ca":
			w.Write([]byte("EXAMPLE-CA-PEM\n"))
		case "/v1/leases/ls_x":
			w.WriteHeader(http.StatusNoContent)
		default:
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "credenza: client \"laptop\" lacks the scopes permission"})
		}
	})
	cfg, key := testConfig(t, srv.url, pubOf(identity))
	v.client = pubOf(key)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	var out map[string]string
	if err := c.Do(ctx, "POST", "/v1/leases", map[string]string{"scope": "laptop-dev"}, &out); err != nil {
		t.Fatal(err)
	}
	if out["scope"] != "laptop-dev" {
		t.Fatalf("decoded %v", out)
	}
	var pem []byte
	if err := c.Do(ctx, "GET", "/v1/ca", nil, &pem); err != nil || string(pem) != "EXAMPLE-CA-PEM\n" {
		t.Fatalf("raw body %q, %v", pem, err)
	}
	if err := c.Do(ctx, "DELETE", "/v1/leases/ls_x", nil, nil); err != nil {
		t.Fatal(err)
	}

	err = c.Do(ctx, "GET", "/v1/secrets", nil, &out)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("Do = %v, want *APIError", err)
	}
	if apiErr.Status != http.StatusForbidden || apiErr.Message != `client "laptop" lacks the scopes permission` || apiErr.Pending {
		t.Fatalf("APIError = %+v", apiErr)
	}
	if strings.HasPrefix(err.Error(), "credenza: ") {
		t.Fatalf("error text %q repeats the prefix the CLI adds", err)
	}
}

func TestConfigPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "credenza")
	path := filepath.Join(dir, "client.json")
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	cfg.Name, cfg.ProxySecret, cfg.ProxyPort, cfg.UnlockHint = "laptop", proxySecret, 8888, exampleHint
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Fatalf("%s has mode %o, want %o", p, fi.Mode().Perm(), want)
		}
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *cfg {
		t.Fatalf("LoadConfig = %+v, want %+v", got, cfg)
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("LoadConfig of a 0644 file = %v, want a refusal", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("LoadConfig in a 0755 directory = %v, want a refusal", err)
	}
	if err := cfg.Save(path); err == nil {
		t.Fatal("Save into a 0755 directory must fail")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"url":"https://credenza-host:8443","extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("LoadConfig must refuse unknown members")
	}
}

func TestConfigErrorsHideSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "credenza")
	path := filepath.Join(dir, "client.json")
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	cfg.Name, cfg.ProxySecret, cfg.ProxyPort = "laptop", proxySecret, 8888
	good := *cfg
	cfg.ServerKey = "EXAMPLE-NOT-A-SECRET-not-base64!"
	err := cfg.Save(path)
	if err == nil {
		t.Fatal("Save of a bad server key must fail")
	}
	for _, secret := range []string{cfg.Key, proxySecret, cfg.ServerKey} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("Save error %q shows a secret", err)
		}
	}

	// Decode errors of a file that holds both secrets.
	if err := good.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(string(raw), `"proxy_port": 8888`, `"proxy_port": "x"`, 1),
		strings.Replace(string(raw), `"key": "`, `"key": 7, "k": "`, 1),
		strings.Replace(string(raw), `"proxy_secret": "`, `"proxy_secret": ["`, 1),
		string(raw[:len(raw)/2]),
	} {
		if bad == string(raw) {
			t.Fatal("test input unchanged")
		}
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		if err == nil {
			t.Fatalf("LoadConfig accepted %q", bad)
		}
		if strings.Contains(err.Error(), good.Key) || strings.Contains(err.Error(), proxySecret) {
			t.Fatalf("LoadConfig error %q shows a secret", err)
		}
	}
	cfg.ServerKey = base64.StdEncoding.EncodeToString(pubOf(newKey(t)))
	cfg.Key = cfg.Key[:20] + "!!!!"
	_, err = New(cfg)
	if err == nil {
		t.Fatal("New with a bad key must fail")
	}
	if strings.Contains(err.Error(), cfg.Key) || strings.Contains(err.Error(), proxySecret) {
		t.Fatalf("error %q shows a secret", err)
	}
}

func TestDefaultConfigPath(t *testing.T) {
	t.Setenv("CREDENZA_CONFIG", "/tmp/example/client.json")
	if p, err := DefaultConfigPath(); err != nil || p != "/tmp/example/client.json" {
		t.Fatalf("DefaultConfigPath = %q, %v", p, err)
	}
	t.Setenv("CREDENZA_CONFIG", "")
	p, err := DefaultConfigPath()
	if err != nil {
		t.Skipf("no user config dir: %v", err)
	}
	base, _ := os.UserConfigDir()
	if p != filepath.Join(base, "credenza", "client.json") {
		t.Fatalf("DefaultConfigPath = %q", p)
	}
}

// waitFor polls cond until it holds, failing the test after 10s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		case <-tick.C:
		}
	}
}

// closedURL returns an https URL on a local port that nothing listens on.
func closedURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return "https://" + addr
}

func TestUnreachableHint(t *testing.T) {
	url := closedURL(t)
	for _, tc := range []struct{ hint, want string }{
		{exampleHint, exampleHint},
		{"", DefaultUnlockHint},
	} {
		cfg, _ := testConfig(t, url, pubOf(newKey(t)))
		cfg.UnlockHint = tc.hint
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Do(context.Background(), "GET", "/v1/self", nil, nil)
		var unreachable *UnreachableError
		if !errors.As(err, &unreachable) {
			t.Fatalf("Do = %v, want *UnreachableError", err)
		}
		want := "credenza at " + url + " does not answer; it may be locked or stopped. On the credenza host: " + tc.want
		if unreachable.URL != url || unreachable.Hint != tc.want || err.Error() != want {
			t.Fatalf("UnreachableError = %+v, text %q, want %q", unreachable, err, want)
		}
	}
	if DefaultUnlockHint != "credenza serve" {
		t.Fatalf("DefaultUnlockHint = %q", DefaultUnlockHint)
	}
	if _, _, _, err := Enroll(context.Background(), url); !errors.As(err, new(*UnreachableError)) {
		t.Fatalf("Enroll = %v, want *UnreachableError", err)
	}
}

// enrollServer answers POST /v1/enroll like serve and GET /v1/self with
// 403 pending until approved is set.
type enrollServer struct {
	*fakeServer
	mu       sync.Mutex
	key      ed25519.PublicKey
	v        *verifier
	approved bool
	busy     int            // answers 503 to the next busy polls
	drops    int            // closes the connection of the next drops polls
	refuse   int            // answers every poll with this status, not pending
	bad      bool           // answers an approved poll with undecodable JSON
	self     map[string]any // members that replace those of the approval
	polls    int
	dropped  int
}

func newEnrollServer(t *testing.T) *enrollServer {
	t.Helper()
	identity := newKey(t)
	e := &enrollServer{v: &verifier{serverFP: sign.Fingerprint(pubOf(identity)), nonces: sign.NewNonceCache(64)}}
	e.fakeServer = newFakeServer(t, identity, func(w http.ResponseWriter, r *http.Request, body []byte) {
		e.mu.Lock()
		defer e.mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/enroll":
			var req struct {
				Key string `json:"key"`
			}
			raw, err := base64.StdEncoding.DecodeString(func() string { json.Unmarshal(body, &req); return req.Key }())
			if err != nil || len(raw) != ed25519.PublicKeySize {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "credenza: bad key"})
				return
			}
			e.key = raw
			e.v.client = raw
			writeJSON(w, http.StatusAccepted, map[string]string{"server": e.v.serverFP})
		case "GET /v1/self":
			if e.drops > 0 {
				e.drops--
				e.dropped++
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			if err := e.v.check(r, body); err != nil {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenza: invalid signature"})
				return
			}
			e.polls++
			if e.busy > 0 {
				e.busy--
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "credenza: server busy, retry"})
				return
			}
			if e.refuse != 0 {
				writeJSON(w, e.refuse, map[string]string{"error": "credenza: request refused"})
				return
			}
			if !e.approved {
				writeJSON(w, http.StatusForbidden, map[string]any{"pending": true, "error": "credenza: enrollment pending the owner's approval"})
				return
			}
			if e.bad {
				io.WriteString(w, badAnswerBody)
				return
			}
			self := map[string]any{
				"name": "laptop", "perms": []string{"mint", "proxy"}, "default_scope": "laptop-dev",
				"proxy_port": 8888, "proxy_secret": proxySecret, "unlock_hint": exampleHint,
			}
			for k, v := range e.self {
				self[k] = v
			}
			writeJSON(w, http.StatusOK, self)
		default:
			http.NotFound(w, r)
		}
	})
	return e
}

func (e *enrollServer) pollCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.polls
}

func (e *enrollServer) dropCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dropped
}

func TestEnrollAndWaitApproved(t *testing.T) {
	e := newEnrollServer(t)
	cfg, serverFP, clientFP, err := Enroll(context.Background(), e.url+"/")
	if err != nil {
		t.Fatal(err)
	}
	if serverFP != e.v.serverFP || cfg.ServerKey != base64.StdEncoding.EncodeToString(pubOf(e.identity)) {
		t.Fatalf("server key %s (%s) not pinned", serverFP, cfg.ServerKey)
	}
	if cfg.URL != e.url {
		t.Fatalf("URL %q, want %q", cfg.URL, e.url)
	}
	e.mu.Lock()
	enrolled := e.key
	e.mu.Unlock()
	if clientFP != sign.Fingerprint(enrolled) {
		t.Fatalf("client fingerprint %s, enrolled key %s", clientFP, sign.Fingerprint(enrolled))
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Still pending: the wait ends with its context.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.WaitApproved(ctx, time.Millisecond, nil) }()
	waitFor(t, "three polls while pending", func() bool {
		select {
		case err := <-done:
			t.Fatalf("WaitApproved returned %v while pending", err)
		default:
		}
		return e.pollCount() >= 3
	})
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitApproved = %v, want context.Canceled", err)
	}
	if cfg.Name != "" || cfg.ProxySecret != "" {
		t.Fatalf("config filled while pending: %+v", cfg)
	}

	e.mu.Lock()
	e.approved = true
	e.busy = 2
	e.mu.Unlock()
	if err := c.WaitApproved(context.Background(), time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	if cfg.Name != "laptop" || cfg.ProxySecret != proxySecret || cfg.ProxyPort != 8888 || cfg.UnlockHint != exampleHint {
		t.Fatalf("config after approval: %+v", cfg)
	}
	e.mu.Lock()
	left := e.busy
	e.mu.Unlock()
	if left != 0 {
		t.Fatalf("WaitApproved returned before the busy answers ended (%d left)", left)
	}
}

func TestEnrollRefusesPlainHTTP(t *testing.T) {
	for _, url := range []string{"http://credenza-host:8443", "credenza-host:8443", "https://", "https://credenza-host:8443/v1", "https://user@credenza-host:8443"} {
		if _, _, _, err := Enroll(context.Background(), url); err == nil {
			t.Fatalf("Enroll(%q) succeeded", url)
		}
	}
}

// TestWaitApprovedSurvivesDroppedConnection: a connection the server
// drops mid-wait does not end the wait; when ctx ends, the last such
// error is kept in the returned one.
func TestWaitApprovedSurvivesDroppedConnection(t *testing.T) {
	e := newEnrollServer(t)
	cfg, _, _, err := Enroll(context.Background(), e.url)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.approved = true
	e.drops = 3
	e.mu.Unlock()
	if err := c.WaitApproved(context.Background(), time.Millisecond, nil); err != nil {
		t.Fatalf("WaitApproved = %v after dropped connections", err)
	}
	if cfg.Name != "laptop" {
		t.Fatalf("config after approval: %+v", cfg)
	}

	e.mu.Lock()
	e.drops = 1 << 30
	base := e.dropped
	e.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.WaitApproved(ctx, time.Millisecond, nil) }()
	waitFor(t, "three dropped polls", func() bool {
		select {
		case err := <-done:
			t.Fatalf("WaitApproved returned %v on a dropped connection", err)
		default:
		}
		return e.dropCount() >= base+3
	})
	cancel()
	err = <-done
	var ended *WaitEndedError
	if !errors.Is(err, context.Canceled) || !errors.As(err, &ended) || ended.Last == nil ||
		!strings.Contains(ended.Last.Error(), "EOF") {
		t.Fatalf("WaitApproved = %v, want a *WaitEndedError with context.Canceled and the last attempt", err)
	}
	if want := "context canceled; last attempt: " + ended.Last.Error(); err.Error() != want {
		t.Fatalf("WaitApproved = %q, want %q", err, want)
	}
}

// TestWaitApprovedBadAnswer: a 2xx answer that does not decode ends the
// wait as a bad answer, not as a network failure to keep waiting on.
func TestWaitApprovedBadAnswer(t *testing.T) {
	e := newEnrollServer(t)
	cfg, _, _, err := Enroll(context.Background(), e.url)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.approved, e.bad = true, true
	e.mu.Unlock()
	notes := 0
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = c.WaitApproved(ctx, time.Millisecond, func(string) { notes++ })
	var bad *BadAnswerError
	if !errors.As(err, &bad) {
		t.Fatalf("WaitApproved = %v, want *BadAnswerError", err)
	}
	if notes != 0 {
		t.Fatalf("bad answer reported as a network failure %d times", notes)
	}
	if cfg.Name != "" || cfg.ProxySecret != "" {
		t.Fatalf("bad answer filled the config: %+v", cfg)
	}
	if strings.Contains(err.Error(), badAnswerCanary) || strings.Contains(err.Error(), "invalid character") {
		t.Fatalf("bad answer quotes peer body text: %q", err)
	}
	if want := "credenza at " + e.url + ": answer is not the expected JSON"; err.Error() != want {
		t.Fatalf("bad answer = %q, want %q", err, want)
	}
}

// badAnswerBody is not JSON, so the decoder names its first byte. The
// canary must never reach the rendered error: it is peer-supplied text.
const (
	badAnswerCanary = "canary-peer-text"
	badAnswerBody   = badAnswerCanary
)

// TestWaitApprovedReturnsOnRefusal: a refusal that is not the pending
// answer ends the wait at once.
func TestWaitApprovedReturnsOnRefusal(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusUnauthorized} {
		e := newEnrollServer(t)
		cfg, _, _, err := Enroll(context.Background(), e.url)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		e.refuse = status
		e.mu.Unlock()
		err = c.WaitApproved(context.Background(), time.Millisecond, nil)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != status || apiErr.Pending {
			t.Fatalf("WaitApproved = %v, want the %d refusal", err, status)
		}
		if n := e.pollCount(); n != 1 {
			t.Fatalf("%d: %d polls, want 1", status, n)
		}
	}
}

// TestWaitApprovedValidatesApproval: an approval with a bad name, no
// proxy secret or a bad port is refused; the unlock hint is cleaned.
func TestWaitApprovedValidatesApproval(t *testing.T) {
	for _, bad := range []map[string]any{
		{"name": "lap\x1b[31mtop"},
		{"name": strings.Repeat("a", 65)},
		{"proxy_secret": ""},
		{"proxy_port": 0},
		{"proxy_port": 65536},
	} {
		e := newEnrollServer(t)
		cfg, _, _, err := Enroll(context.Background(), e.url)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		e.approved, e.self = true, bad
		e.mu.Unlock()
		if err := c.WaitApproved(context.Background(), time.Millisecond, nil); err == nil {
			t.Fatalf("approval %v accepted", bad)
		}
		if cfg.Name != "" || cfg.ProxySecret != "" {
			t.Fatalf("approval %v filled the config: %+v", bad, cfg)
		}
	}

	e := newEnrollServer(t)
	cfg, _, _, err := Enroll(context.Background(), e.url)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.approved = true
	e.self = map[string]any{"unlock_hint": "ssh credenza-host\x1b]0;x\x07 credenza serve\u202e" + strings.Repeat("x", 4096)}
	e.mu.Unlock()
	if err := c.WaitApproved(context.Background(), time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cfg.UnlockHint, "ssh credenza-host]0;x credenza serve") || len(cfg.UnlockHint) > maxHint {
		t.Fatalf("unlock hint %q (%d bytes) not cleaned and bounded", cfg.UnlockHint, len(cfg.UnlockHint))
	}
	assertPrintable(t, cfg.UnlockHint)
}

func assertPrintable(t *testing.T, s string) {
	t.Helper()
	for _, r := range s {
		if !unicode.IsPrint(r) {
			t.Fatalf("%q holds the non-printable %U", s, r)
		}
	}
}

// TestAPIErrorCleaned: the server's error text loses control characters
// and is bounded.
func TestAPIErrorCleaned(t *testing.T) {
	identity := newKey(t)
	msg := "credenza: bad\x1b[2J\r\nthing\u202e " + strings.Repeat("y", 100000)
	srv := newFakeServer(t, identity, func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
	})
	cfg, _ := testConfig(t, srv.url, pubOf(identity))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Do(context.Background(), "GET", "/v1/self", nil, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("Do = %v, want *APIError", err)
	}
	if !strings.HasPrefix(apiErr.Message, "bad[2J thing y") || len(apiErr.Message) > maxMessage {
		t.Fatalf("message %q (%d bytes) not cleaned and bounded", apiErr.Message[:min(len(apiErr.Message), 40)], len(apiErr.Message))
	}
	assertPrintable(t, apiErr.Message)
}

// newOtherServer starts a TLS server that presents cert and counts its
// requests.
func newOtherServer(t *testing.T, cfg *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		writeJSON(w, http.StatusAccepted, map[string]string{"server": "EXAMPLE"})
	}))
	srv.TLS = cfg
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

// ecdsaCertificate is a self-signed certificate with a P-256 key.
func ecdsaCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "credenza-host"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestServerNotCredenza: a server with a non-Ed25519 key or without TLS
// 1.3 is neither accepted nor reported as unreachable; with a pinned key
// the non-Ed25519 one is ErrServerKeyChanged.
func TestServerNotCredenza(t *testing.T) {
	ed, err := api.Certificate(newKey(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		cfg     *tls.Config
		changed bool
	}{
		{"ecdsa", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ecdsaCertificate(t)}}, true},
		{"tls12", &tls.Config{MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{ed}}, false},
	} {
		url, hits := newOtherServer(t, tc.cfg)
		cfg, _ := testConfig(t, url, pubOf(newKey(t)))
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Do(context.Background(), "GET", "/v1/self", nil, nil)
		if err == nil || errors.As(err, new(*UnreachableError)) {
			t.Fatalf("%s: Do = %v, want a refusal that is not unreachable", tc.name, err)
		}
		if tc.changed && !errors.Is(err, ErrServerKeyChanged) {
			t.Fatalf("%s: Do = %v, want ErrServerKeyChanged", tc.name, err)
		}
		if _, _, _, err := Enroll(context.Background(), url); err == nil || errors.As(err, new(*UnreachableError)) {
			t.Fatalf("%s: Enroll = %v, want a refusal that is not unreachable", tc.name, err)
		}
		if n := hits.Load(); n != 0 {
			t.Fatalf("%s: server got %d requests", tc.name, n)
		}
	}
}

// TestRedirectNotFollowed: a redirect is an error answer; neither the
// signed request nor the enrollment goes to its target.
func TestRedirectNotFollowed(t *testing.T) {
	identity := newKey(t)
	var target atomic.Int32
	srv := newFakeServer(t, identity, func(w http.ResponseWriter, r *http.Request, _ []byte) {
		if r.URL.Path == "/elsewhere" {
			target.Add(1)
			writeJSON(w, http.StatusAccepted, map[string]string{})
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	cfg, _ := testConfig(t, srv.url, pubOf(identity))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Do(context.Background(), "POST", "/v1/leases", map[string]string{"scope": "laptop-dev"}, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
		t.Fatalf("Do = %v, want the 307 as an *APIError", err)
	}
	if _, _, _, err := Enroll(context.Background(), srv.url); err == nil {
		t.Fatal("Enroll followed a redirect")
	}
	if n := target.Load(); n != 0 {
		t.Fatalf("redirect target got %d requests", n)
	}
}

// TestPinInVerifyConnection: the pin is checked by VerifyConnection,
// which runs on every handshake, resumed or not.
func TestPinInVerifyConnection(t *testing.T) {
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tc := c.hc.Transport.(*http.Transport).TLSClientConfig
	if tc.VerifyConnection == nil || tc.VerifyPeerCertificate != nil {
		t.Fatal("the pin is not in VerifyConnection")
	}
	other, err := api.Certificate(newKey(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(other.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.VerifyConnection(tls.ConnectionState{DidResume: true, PeerCertificates: []*x509.Certificate{leaf}}); !errors.Is(err, ErrServerKeyChanged) {
		t.Fatalf("VerifyConnection on a resumed handshake = %v, want ErrServerKeyChanged", err)
	}
	if err := tc.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, ErrServerKeyChanged) {
		t.Fatalf("VerifyConnection without a certificate = %v, want ErrServerKeyChanged", err)
	}
}

// TestDNSFailureNotUnreachable: a name that does not resolve is reported
// as such, not as a locked or stopped credenza.
func TestDNSFailureNotUnreachable(t *testing.T) {
	dnsErr := &url.Error{Op: "Get", URL: "https://credenza-host:8443/v1/self", Err: &net.OpError{
		Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "credenza-host", IsNotFound: true},
	}}
	err := transportError(context.Background(), dnsErr, "https://credenza-host:8443", DefaultUnlockHint)
	if errors.As(err, new(*UnreachableError)) || !strings.Contains(err.Error(), "no such host") {
		t.Fatalf("transportError = %v, want the DNS failure", err)
	}
}

func TestConfigTrailingDataAndSymlink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "credenza")
	path := filepath.Join(dir, "client.json")
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	cfg.Name, cfg.ProxySecret, cfg.ProxyPort = "laptop", proxySecret, 8888
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, []byte("trailing")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("LoadConfig accepted trailing data")
	}
	if err := os.WriteFile(path, append(raw, raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("LoadConfig accepted a second object")
	}

	regular := filepath.Join(dir, "regular.json")
	if err := os.WriteFile(regular, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(link); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("LoadConfig of a symlink = %v, want a refusal", err)
	}
}

func TestSaveRequiresName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credenza", "client.json")
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	if err := cfg.Save(path); err == nil {
		t.Fatal("Save of an unapproved configuration succeeded")
	}
	assertNoFile(t, path)
}

func assertNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists (%v)", path, err)
	}
}

// TestConfigTooLarge: a file longer than maxConfig is refused, even when
// its object ends before the limit and only padding and data follow.
func TestConfigTooLarge(t *testing.T) {
	path := filepath.Join(privateTestDir(t), "client.json")
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	cfg.Name, cfg.ProxySecret, cfg.ProxyPort = "laptop", proxySecret, 8888
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	padded := append(raw, bytes.Repeat([]byte(" "), maxConfig-len(raw))...)
	if err := os.WriteFile(path, padded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatalf("LoadConfig of a %d-byte file = %v", len(padded), err)
	}
	if err := os.WriteFile(path, append(padded, "trailing"...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("LoadConfig with data past %d bytes = %v, want a refusal", maxConfig, err)
	}
}

// privateTestDir returns a new directory with mode 0700.
func privateTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "credenza")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestSaveDirSyncFailure: a directory sync that fails after the rename
// leaves the file in place and is reported as a *DirSyncError, not as a
// failed save.
func TestSaveDirSyncFailure(t *testing.T) {
	old := syncDir
	syncDir = func(string) error { return errors.New("sync failed") }
	t.Cleanup(func() { syncDir = old })
	dir := privateTestDir(t)
	path := filepath.Join(dir, "client.json")
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	cfg.Name, cfg.ProxySecret, cfg.ProxyPort = "laptop", proxySecret, 8888
	err := cfg.Save(path)
	var syncErr *DirSyncError
	if !errors.As(err, &syncErr) || syncErr.Dir != dir {
		t.Fatalf("Save = %v, want a *DirSyncError for %s", err, dir)
	}
	if got, err := LoadConfig(path); err != nil || got.Name != "laptop" {
		t.Fatalf("LoadConfig after the sync failure = %+v, %v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("directory holds %v (%v), want only client.json", entries, err)
	}
}

// TestWaitApprovedNotesFirstFailure: the first network failure of the
// wait is reported once, with a short cause; later ones are not.
func TestWaitApprovedNotesFirstFailure(t *testing.T) {
	e := newEnrollServer(t)
	cfg, _, _, err := Enroll(context.Background(), e.url)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.approved = true
	e.drops = 3
	e.mu.Unlock()
	var causes []string
	if err := c.WaitApproved(context.Background(), time.Millisecond, func(cause string) { causes = append(causes, cause) }); err != nil {
		t.Fatalf("WaitApproved = %v", err)
	}
	if len(causes) != 1 || causes[0] != "EOF" {
		t.Fatalf("failure notes %q, want one \"EOF\"", causes)
	}

	cfg, _ = testConfig(t, closedURL(t), pubOf(newKey(t)))
	if c, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	causes = nil
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := c.WaitApproved(ctx, time.Millisecond, func(cause string) { causes = append(causes, cause) }); !errors.As(err, new(*UnreachableError)) {
		t.Fatalf("WaitApproved = %v, want the unreachable last attempt", err)
	}
	if len(causes) != 1 || causes[0] != "no answer" {
		t.Fatalf("failure notes %q, want one \"no answer\"", causes)
	}
}
