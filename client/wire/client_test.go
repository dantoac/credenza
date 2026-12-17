// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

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
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/dantoac/credenza/v4/internal/api"
	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/sign"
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
				"max_session": 86400,
			}
			for k, v := range e.self {
				if v == nil {
					delete(self, k)
					continue
				}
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

// backendPerms is what a client that mints and writes scopes and hosts
// holds: no proxy permission.
var backendPerms = []string{"mint", "scopes", "hosts"}

// approveWith enrolls against a fake server that approves with the default
// answer changed by self (a nil value drops the member), and returns the
// configuration and the error of WaitApproved.
func approveWith(t *testing.T, self map[string]any) (*Config, error) {
	t.Helper()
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
	e.approved, e.self = true, self
	e.mu.Unlock()
	return cfg, c.WaitApproved(context.Background(), time.Millisecond, nil)
}

func TestWaitApprovedBackendWithoutProxy(t *testing.T) {
	for name, self := range map[string]map[string]any{
		"no secret":              {"perms": backendPerms, "proxy_secret": nil},
		"no secret, no port":     {"perms": backendPerms, "proxy_secret": nil, "proxy_port": nil},
		"empty secret":           {"perms": backendPerms, "proxy_secret": ""},
		"no proxy_name":          {"perms": backendPerms, "proxy_secret": nil, "proxy_name": nil},
		"only mint":              {"perms": []string{"mint"}, "proxy_secret": nil, "proxy_port": nil},
		"secret from old server": {"perms": backendPerms, "proxy_secret": proxySecret},
	} {
		cfg, err := approveWith(t, self)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cfg.Name != "laptop" {
			t.Fatalf("%s: config %+v is not filled", name, cfg)
		}
		if cfg.ProxySecret != "" {
			t.Fatalf("%s: a client without the proxy permission keeps a proxy secret", name)
		}
		if err := cfg.Save(filepath.Join(privateTestDir(t), "client.json")); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestWaitApprovedProxyStillRequiresSecret(t *testing.T) {
	for name, self := range map[string]map[string]any{
		"no secret":     {"perms": []string{"proxy"}, "proxy_secret": nil},
		"empty secret":  {"perms": []string{"mint", "proxy"}, "proxy_secret": ""},
		"backend+proxy": {"perms": []string{"mint", "scopes", "hosts", "proxy"}, "proxy_secret": nil},
		"no port":       {"perms": []string{"proxy"}, "proxy_port": 0},
	} {
		cfg, err := approveWith(t, self)
		if err == nil {
			t.Fatalf("%s: approval accepted", name)
		}
		if cfg.Name != "" || cfg.ProxySecret != "" {
			t.Fatalf("%s: a refused approval filled the config: %+v", name, cfg)
		}
	}
}

func TestEnrollBackendWithoutProxy(t *testing.T) {
	e := newEnrollServer(t)
	e.mu.Lock()
	e.approved = true
	e.self = map[string]any{"perms": backendPerms, "proxy_secret": nil}
	e.mu.Unlock()
	cfg, _, _, err := Enroll(context.Background(), e.url)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.WaitApproved(context.Background(), time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateTestDir(t), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *cfg || got.ProxySecret != "" {
		t.Fatalf("LoadConfig = %+v, want %+v without a proxy secret", got, cfg)
	}
	// The saved client signs for the routes its permissions allow.
	c2, err := New(got)
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.Do(context.Background(), "GET", "/v1/self", nil, new(map[string]any)); err != nil {
		t.Fatal(err)
	}
}

func TestSelfMissingPermsFailsClosed(t *testing.T) {
	for name, self := range map[string]map[string]any{
		"absent":   {"perms": nil},
		"null":     {"perms": json.RawMessage("null")},
		"not list": {"perms": "mint"},
	} {
		cfg, err := approveWith(t, self)
		if err == nil || cfg.Name != "" {
			t.Fatalf("%s: err %v, config %+v", name, err, cfg)
		}
	}
}

func TestSelfRejectsUnexpectedPermissions(t *testing.T) {
	for name, perms := range map[string][]string{
		"unknown":  {"mint", "admin"},
		"empty":    {""},
		"repeated": {"mint", "mint"},
		"case":     {"Mint"},
	} {
		cfg, err := approveWith(t, map[string]any{"perms": perms, "proxy_secret": nil})
		if err == nil || cfg.Name != "" {
			t.Fatalf("%s: err %v, config %+v", name, err, cfg)
		}
	}
	// No permission at all is a valid, if useless, approval.
	if _, err := approveWith(t, map[string]any{"perms": []string{}, "proxy_secret": nil}); err != nil {
		t.Fatalf("an approval without permissions: %v", err)
	}
}

func TestProxyNameDiffersFromURLHost(t *testing.T) {
	// The API is reached by IP (the test server's own), the proxy by name.
	cfg, err := approveWith(t, map[string]any{"proxy_name": "proxy.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if host := hostOf(t, cfg.URL); net.ParseIP(host) == nil {
		t.Fatalf("test needs an IP API URL, got %q", cfg.URL)
	}
	if cfg.ProxyName != "proxy.example.test" {
		t.Fatalf("ProxyName = %q", cfg.ProxyName)
	}
	path := filepath.Join(privateTestDir(t), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(path)
	if err != nil || got.ProxyName != cfg.ProxyName {
		t.Fatalf("LoadConfig = %+v, %v", got, err)
	}
	// A proxy name must be a DNS name, as in credenza serve.
	for _, bad := range []string{"203.0.113.7", "Proxy.Example", "proxy name", "-x.example", "x\x1b[0m"} {
		cfg, err := approveWith(t, map[string]any{"proxy_name": bad})
		if err == nil || cfg.Name != "" {
			t.Fatalf("proxy_name %q accepted: %v %+v", bad, err, cfg)
		}
	}
	// A client without proxy does not need one.
	if _, err := approveWith(t, map[string]any{"perms": backendPerms, "proxy_secret": nil, "proxy_name": nil}); err != nil {
		t.Fatal(err)
	}
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

func TestBackendClientAtIPURL(t *testing.T) {
	e := newEnrollServer(t)
	if net.ParseIP(hostOf(t, e.url)) == nil {
		t.Fatalf("test server URL %q is not an IP", e.url)
	}
	e.mu.Lock()
	e.approved = true
	e.self = map[string]any{"perms": backendPerms, "proxy_secret": nil}
	e.mu.Unlock()
	cfg, _, _, err := Enroll(context.Background(), e.url)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.WaitApproved(context.Background(), time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(filepath.Join(privateTestDir(t), "client.json")); err != nil {
		t.Fatal(err)
	}
}

func TestSelfMetadataHasNoSecretValues(t *testing.T) {
	e := newEnrollServer(t)
	e.mu.Lock()
	e.approved = true
	e.self = map[string]any{
		"perms": []string{"mint", "scopes", "hosts", "proxy"}, "scope_prefix": "team/", "scope_secrets": []string{"example-token"},
		"host_prefix": "host-", "mint": []string{"laptop-dev"}, "from": []string{"192.0.2.0/24"}, "direct": false,
		"max_conns": 8, "max_session": 5400, "proxy_name": "proxy.example.test", "unexpected_member": "EXAMPLE-NOT-A-SECRET-X",
	}
	e.mu.Unlock()
	cfg, _, _, err := Enroll(context.Background(), e.url)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	self, err := c.Self(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if self.Name != "laptop" || self.ScopePrefix != "team/" || self.HostPrefix != "host-" || self.MaxConns != 8 || self.MaxSessionSeconds != 5400 ||
		self.ProxyName != "proxy.example.test" || len(self.ScopeSecrets) != 1 || len(self.From) != 1 ||
		!self.Has(PermScopes) || !self.Has(PermHosts) || !self.Has(PermProxy) {
		t.Fatalf("Self = %+v", self)
	}
	// The typed answer has no member that could hold a secret, a proxy
	// secret or a member the client does not know.
	raw, err := json.Marshal(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{proxySecret, "EXAMPLE-NOT-A-SECRET", "proxy_secret", "unexpected_member"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("Self %s carries %q", raw, leak)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", self, self), proxySecret) {
		t.Fatal("formatting Self shows the proxy secret")
	}
}

func TestSelfAnswerFailsClosed(t *testing.T) {
	for name, self := range map[string]map[string]any{
		"no perms":   {"perms": nil},
		"bad perm":   {"perms": []string{"root"}},
		"bad prefix": {"scope_prefix": 7},
		"bad from":   {"from": []string{"not-a-prefix"}},
		"bad max":    {"max_conns": -1},
		// max_session: whole seconds within what serve accepts, and
		// required of a client that mints.
		"no session":       {"max_session": nil},
		"null session":     {"max_session": json.RawMessage("null")},
		"zero session":     {"max_session": 0},
		"negative session": {"max_session": -1},
		"short session":    {"max_session": 59},
		"long session":     {"max_session": 720*3600 + 1},
		"huge session":     {"max_session": int64(1) << 62},
		"text session":     {"max_session": "24h"},
		"fraction session": {"max_session": 90.5},
		"bad without mint": {"perms": []string{"proxy"}, "max_session": 59},
		"bad name":         {"name": "Not Valid"},
		"bad proxy":        {"proxy_name": "203.0.113.7"},
		"control text":     {"scope_prefix": "a\x1b[0m"},
	} {
		e := newEnrollServer(t)
		e.mu.Lock()
		e.approved, e.self = true, self
		e.mu.Unlock()
		cfg, _, _, err := Enroll(context.Background(), e.url)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.Self(context.Background()); err == nil {
			t.Fatalf("%s: Self accepted %+v", name, got)
		}
	}
}

// The bounds of max_session are accepted, and a client that cannot mint
// needs none.
func TestSelfMaxSessionAccepted(t *testing.T) {
	for name, tc := range map[string]struct {
		self map[string]any
		want int
	}{
		"shortest":     {map[string]any{"max_session": 60}, 60},
		"longest":      {map[string]any{"max_session": 720 * 3600}, 720 * 3600},
		"without mint": {map[string]any{"perms": []string{"proxy"}, "max_session": nil}, 0},
	} {
		e := newEnrollServer(t)
		e.mu.Lock()
		e.approved, e.self = true, tc.self
		e.mu.Unlock()
		cfg, _, _, err := Enroll(context.Background(), e.url)
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Self(context.Background())
		if err != nil || got.MaxSessionSeconds != tc.want {
			t.Fatalf("%s: Self = %+v, %v; want max session %d", name, got, err, tc.want)
		}
	}
}

// Enrollment needs no max_session, so it still works against a server
// that does not publish it, and refuses one outside the bounds.
func TestWaitApprovedMaxSession(t *testing.T) {
	if _, err := approveWith(t, map[string]any{"max_session": nil}); err != nil {
		t.Fatalf("approval without max_session = %v", err)
	}
	if _, err := approveWith(t, map[string]any{"max_session": 59}); err == nil {
		t.Fatal("approval with max_session 59 accepted")
	}
}

func TestWireRejectsReplaySkewAndServerKeyChange(t *testing.T) {
	identity := newKey(t)
	v := &verifier{serverFP: sign.Fingerprint(pubOf(identity)), nonces: sign.NewNonceCache(16)}
	var mu sync.Mutex
	var seen []*http.Request
	var bodies [][]byte
	srv := newFakeServer(t, identity, func(w http.ResponseWriter, r *http.Request, body []byte) {
		mu.Lock()
		seen = append(seen, r.Clone(context.Background()))
		bodies = append(bodies, body)
		mu.Unlock()
		if err := v.check(r, body); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenza: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"name": "laptop", "perms": []string{"mint"}, "max_session": 86400})
	})
	cfg, key := testConfig(t, srv.url, pubOf(identity))
	v.client = pubOf(key)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.Self(ctx); err != nil {
		t.Fatal(err)
	}

	// Replay: the same signed request sent again is refused.
	mu.Lock()
	first, firstBody := seen[0], bodies[0]
	mu.Unlock()
	pinned := pubOf(identity)
	hc := httpClient(pinnedVerifier(srv.url, pinned))
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.url+"/v1/self", bytes.NewReader(firstBody))
	for _, h := range []string{sign.HeaderKey, sign.HeaderTime, sign.HeaderNonce, sign.HeaderSig} {
		req.Header.Set(h, first.Header.Get(h))
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed request answered %d, want 401", resp.StatusCode)
	}

	// Skew: a client whose clock is outside the window is refused.
	c.now = func() time.Time { return time.Now().Add(-2 * sign.Window) }
	_, err = c.Self(ctx)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized {
		t.Fatalf("skewed Self = %v, want a 401 APIError", err)
	}
	c.now = time.Now

	// Another server key: refused before any request is sent.
	other := newFakeServer(t, newKey(t), func(w http.ResponseWriter, r *http.Request, _ []byte) {
		t.Error("a request reached a server with another key")
	})
	cfg2 := *cfg
	cfg2.URL = other.url
	c2, err := New(&cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Self(ctx); !errors.Is(err, ErrServerKeyChanged) {
		t.Fatalf("Self against another key = %v, want ErrServerKeyChanged", err)
	}
}

func TestPublicClientConfigParity(t *testing.T) {
	// A file written by credenza 3.0 loads unchanged, member by member.
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	cfg.Name, cfg.ProxySecret, cfg.ProxyPort, cfg.UnlockHint = "laptop", proxySecret, 8888, exampleHint
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	want := []string{"url", "server_key", "name", "key", "proxy_secret", "unlock_hint", "proxy_port"}
	for _, m := range want {
		if _, ok := members[m]; !ok {
			t.Fatalf("configuration lost the member %q: %s", m, raw)
		}
	}
	if len(members) != len(want) {
		t.Fatalf("configuration has members %v, want %v", members, want)
	}
	path := filepath.Join(privateTestDir(t), "client.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(path)
	if err != nil || *got != *cfg {
		t.Fatalf("LoadConfig = %+v, %v", got, err)
	}
	// A configuration with no proxy name writes none.
	if strings.Contains(string(raw), "proxy_name") {
		t.Fatalf("configuration without a proxy name writes one: %s", raw)
	}
}

func TestExternalModuleImportsOnlyPublicClient(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool")
	}
	dir := filepath.Join("..", "..", "tests", "external", "wire")
	run := func(args ...string) string {
		cmd := exec.Command(goBin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOWORK=off")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	imports := strings.Fields(run("list", "-f", `{{join .Imports " "}}`, "."))
	var credenza []string
	for _, p := range imports {
		if strings.HasPrefix(p, "github.com/dantoac/credenza") {
			credenza = append(credenza, p)
		}
	}
	if len(credenza) != 1 || credenza[0] != "github.com/dantoac/credenza/v4/client/wire" {
		t.Fatalf("the external module imports %v, want only client/wire", credenza)
	}
	run("build", "./...")
}

// metadataServer answers signed GET requests with the body set for their
// path, and 404 for any other path.
func metadataServer(t *testing.T, bodies map[string]any) *Client {
	t.Helper()
	identity := newKey(t)
	v := &verifier{serverFP: sign.Fingerprint(pubOf(identity)), nonces: sign.NewNonceCache(64)}
	srv := newFakeServer(t, identity, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if err := v.check(r, body); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenza: " + err.Error()})
			return
		}
		out, ok := bodies[r.Method+" "+r.URL.Path]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "credenza: not found"})
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	cfg, key := testConfig(t, srv.url, pubOf(identity))
	v.client = pubOf(key)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func exampleSecrets() []map[string]any {
	return []map[string]any{
		{"name": "example-deny", "hosts": []string{"api.example.com"}, "header": "X-Api-Key",
			"deny_paths": []string{"/admin/"}, "type": "static"},
		{"name": "example-refresh", "hosts": []string{"api.example.com"}, "header": "Authorization",
			"type": "refresh", "profile": "example-profile", "meta": map[string]string{"account_id": "public-id"},
			"routing": map[string]string{
				"agent_refresh": "stub", "token_url": "https://auth.example.com/oauth/token", "agent_refresh_path": "/oauth/token",
			}},
	}
}

func TestWireSecretsMetadataTyped(t *testing.T) {
	c := metadataServer(t, map[string]any{"GET /v1/secrets": exampleSecrets()})
	got, err := c.Secrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("Secrets = %+v", got)
	}
	if d := got[0]; d.Name != "example-deny" || d.Type != "static" || d.Header != "X-Api-Key" ||
		len(d.DenyPaths) != 1 || d.DenyPaths[0] != "/admin/" || d.Routing != nil {
		t.Fatalf("static secret %+v", d)
	}
	want := SecretRouting{AgentRefresh: "stub", TokenURL: "https://auth.example.com/oauth/token", AgentRefreshPath: "/oauth/token"}
	if r := got[1]; r.Type != "refresh" || r.Profile != "example-profile" || r.Meta["account_id"] != "public-id" ||
		r.Routing == nil || *r.Routing != want {
		t.Fatalf("refresh secret %+v routing %+v", r, r.Routing)
	}
}

func TestWireSecretsRejectsBadAnswer(t *testing.T) {
	cases := map[string]func(s []map[string]any){
		"value":              func(s []map[string]any) { s[0]["value"] = "EXAMPLE-NOT-A-SECRET-VALUE" },
		"refresh token":      func(s []map[string]any) { s[1]["refresh_token"] = "EXAMPLE-NOT-A-SECRET-REFRESH" },
		"extra":              func(s []map[string]any) { s[1]["extra"] = map[string]string{"client_secret": "x"} },
		"unknown member":     func(s []map[string]any) { s[0]["unexpected_member"] = "x" },
		"no name":            func(s []map[string]any) { delete(s[0], "name") },
		"no type":            func(s []map[string]any) { delete(s[0], "type") },
		"no hosts":           func(s []map[string]any) { delete(s[0], "hosts") },
		"bad name":           func(s []map[string]any) { s[0]["name"] = "Bad Name\x1b[0m" },
		"bad host":           func(s []map[string]any) { s[0]["hosts"] = []string{"192.0.2.1"} },
		"bad header":         func(s []map[string]any) { s[0]["header"] = "Cookie" },
		"bad deny path":      func(s []map[string]any) { s[0]["deny_paths"] = []string{"admin"} },
		"bad type":           func(s []map[string]any) { s[0]["type"] = "other" },
		"static routing":     func(s []map[string]any) { s[0]["routing"] = s[1]["routing"] },
		"static profile":     func(s []map[string]any) { s[0]["profile"] = "example-profile" },
		"refresh no profile": func(s []map[string]any) { delete(s[1], "profile") },
		"bad meta key":       func(s []map[string]any) { s[1]["meta"] = map[string]string{"Bad Key": "x"} },
		"bad meta value":     func(s []map[string]any) { s[1]["meta"] = map[string]string{"account_id": "x\x1b[0m"} },
		"routing mode":       func(s []map[string]any) { s[1]["routing"].(map[string]string)["agent_refresh"] = "pass" },
		"routing http": func(s []map[string]any) {
			s[1]["routing"].(map[string]string)["token_url"] = "http://auth.example.com/oauth/token"
		},
		"routing path":   func(s []map[string]any) { s[1]["routing"].(map[string]string)["agent_refresh_path"] = "oauth/token" },
		"routing no url": func(s []map[string]any) { delete(s[1]["routing"].(map[string]string), "token_url") },
		"duplicate name": func(s []map[string]any) { s[1]["name"] = "example-deny" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			s := exampleSecrets()
			r := map[string]string{}
			for k, v := range s[1]["routing"].(map[string]string) {
				r[k] = v
			}
			s[1]["routing"] = r
			edit(s)
			c := metadataServer(t, map[string]any{"GET /v1/secrets": s})
			got, err := c.Secrets(context.Background())
			var bad *BadAnswerError
			if !errors.As(err, &bad) || got != nil {
				t.Fatalf("Secrets = %+v, %v; want a *BadAnswerError", got, err)
			}
			if strings.Contains(err.Error(), "EXAMPLE-NOT-A-SECRET") {
				t.Fatalf("error carries a value: %v", err)
			}
		})
	}
}

// exampleCAs returns a new interception CA and a new proxy CA, as PEM.
func exampleCAs(t *testing.T) (string, string) {
	t.Helper()
	interception, _, err := ca.New(ca.DefaultName, []string{"example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	proxy, _, err := ca.NewProxy([]string{"proxy.example.test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return string(interception), string(proxy)
}

func exampleCAMetadata(interception, proxy string) map[string]string {
	return map[string]string{
		"generation": CAGeneration(interception, proxy, "proxy.example.test"), "proxy_name": "proxy.example.test",
		"interception_ca": interception, "proxy_ca": proxy,
	}
}

func TestWireCAMetadata(t *testing.T) {
	interception, proxy := exampleCAs(t)
	c := metadataServer(t, map[string]any{"GET /v1/ca/metadata": exampleCAMetadata(interception, proxy)})
	got, err := c.CAMetadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.InterceptionCA) != interception || string(got.ProxyCA) != proxy || got.ProxyName != "proxy.example.test" ||
		got.Generation != CAGeneration(interception, proxy, "proxy.example.test") {
		t.Fatalf("CAMetadata = %+v", got)
	}
	// The generation covers each member and their order.
	other, _ := exampleCAs(t)
	gens := map[string]bool{got.Generation: true}
	for _, g := range []string{
		CAGeneration(other, proxy, "proxy.example.test"),
		CAGeneration(interception, proxy, "other.example.test"),
		CAGeneration(proxy, interception, "proxy.example.test"),
		CAGeneration(interception+proxy, "", "proxy.example.test"),
	} {
		if gens[g] || len(g) != 64 {
			t.Fatalf("generation %q repeats or is not SHA-256 hex", g)
		}
		gens[g] = true
	}
}

func TestWireCAMetadataRejectsBadAnswer(t *testing.T) {
	interception, proxy := exampleCAs(t)
	other, _ := exampleCAs(t)
	notCert := "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----\n"
	regen := func(m map[string]string) {
		m["generation"] = CAGeneration(m["interception_ca"], m["proxy_ca"], m["proxy_name"])
	}
	cases := map[string]func(m map[string]string){
		"generation mismatch": func(m map[string]string) { m["generation"] = strings.Repeat("0", 64) },
		"generation not hex":  func(m map[string]string) { m["generation"] = "EXAMPLE" },
		"no generation":       func(m map[string]string) { delete(m, "generation") },
		"no proxy name":       func(m map[string]string) { delete(m, "proxy_name"); regen(m) },
		"IP proxy name":       func(m map[string]string) { m["proxy_name"] = "192.0.2.1"; regen(m) },
		"no interception":     func(m map[string]string) { delete(m, "interception_ca"); regen(m) },
		"no proxy CA":         func(m map[string]string) { delete(m, "proxy_ca"); regen(m) },
		"extra interception":  func(m map[string]string) { m["interception_ca"] += other; regen(m) },
		"extra proxy":         func(m map[string]string) { m["proxy_ca"] += other; regen(m) },
		"not a certificate":   func(m map[string]string) { m["interception_ca"] = notCert; regen(m) },
		"trailing data":       func(m map[string]string) { m["proxy_ca"] += "trailing"; regen(m) },
		"swapped labels": func(m map[string]string) {
			m["interception_ca"], m["proxy_ca"] = m["proxy_ca"], m["interception_ca"]
			regen(m)
		},
		"same CA twice":  func(m map[string]string) { m["proxy_ca"] = m["interception_ca"]; regen(m) },
		"unknown member": func(m map[string]string) { m["key_pem"] = "EXAMPLE-NOT-A-SECRET-KEY" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			m := exampleCAMetadata(interception, proxy)
			edit(m)
			c := metadataServer(t, map[string]any{"GET /v1/ca/metadata": m})
			got, err := c.CAMetadata(context.Background())
			var bad *BadAnswerError
			if !errors.As(err, &bad) || got != nil {
				t.Fatalf("CAMetadata = %+v, %v; want a *BadAnswerError", got, err)
			}
			if strings.Contains(err.Error(), "EXAMPLE-NOT-A-SECRET") || strings.Contains(err.Error(), "BEGIN") {
				t.Fatalf("error carries the answer: %v", err)
			}
		})
	}
}

// leaseServer answers POST and GET /v1/leases with the given bodies after
// checking the signature, and keeps the last mint body.
func leaseServer(t *testing.T, mint, list any) (*Client, *[]byte) {
	t.Helper()
	identity := newKey(t)
	v := &verifier{serverFP: sign.Fingerprint(pubOf(identity)), nonces: sign.NewNonceCache(16)}
	var seen []byte
	srv := newFakeServer(t, identity, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if err := v.check(r, body); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenza: " + err.Error()})
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/leases":
			seen = body
			writeJSON(w, http.StatusOK, mint)
		case "GET /v1/leases":
			writeJSON(w, http.StatusOK, list)
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "credenza: not found"})
		}
	})
	cfg, key := testConfig(t, srv.url, pubOf(identity))
	v.client = pubOf(key)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, &seen
}

const exampleOp = "0123456789abcdef0123456789abcdef"

func TestWireMintSendsOperationID(t *testing.T) {
	c, seen := leaseServer(t, map[string]any{
		"lease": "ls_example", "expires": time.Now().Add(time.Hour), "tokens": []any{}, "unset": []string{}, "local_login": []string{},
	}, nil)
	if _, err := c.Mint(context.Background(), MintRequest{Scope: "pool/a", OperationID: exampleOp}); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(*seen, &body); err != nil || body["operation_id"] != exampleOp {
		t.Fatalf("mint body %s, want the operation id", *seen)
	}
	if _, err := c.Mint(context.Background(), MintRequest{Scope: "pool/a"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(*seen), "operation_id") {
		t.Fatalf("mint body %s carries an empty operation id", *seen)
	}
	for _, id := range []string{"x", strings.ToUpper(exampleOp), exampleOp + "0"} {
		*seen = nil
		if _, err := c.Mint(context.Background(), MintRequest{Scope: "pool/a", OperationID: id}); err == nil || *seen != nil {
			t.Fatalf("operation id %q: %v, want a refusal before the request", id, err)
		}
	}
}

func TestWireLeasesHaveOperationID(t *testing.T) {
	created := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	c, _ := leaseServer(t, nil, []any{
		map[string]any{"lease": "ls_a", "scope": "pool/a", "presenters": []string{"pool-1"}, "expires": created.Add(time.Hour),
			"operation_id": exampleOp, "created_at": created},
		map[string]any{"lease": "ls_b", "scope": "pool/a", "presenters": []string{"pool-1"}, "expires": created.Add(time.Hour),
			"created_at": created},
	})
	got, err := c.Leases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].OperationID != exampleOp || !got[0].CreatedAt.Equal(created) || got[1].OperationID != "" {
		t.Fatalf("Leases = %+v", got)
	}
}
