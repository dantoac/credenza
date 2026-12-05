// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package apiclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	path := filepath.Join(t.TempDir(), "client.json")
	cfg, _ := testConfig(t, "https://credenza-host:8443", pubOf(newKey(t)))
	cfg.ProxySecret = proxySecret
	cfg.ServerKey = "EXAMPLE-NOT-A-SECRET-not-base64!"
	if err := cfg.Save(path); err == nil {
		t.Fatal("Save of a bad server key must fail")
	}
	cfg.ServerKey = base64.StdEncoding.EncodeToString(pubOf(newKey(t)))
	cfg.Key = cfg.Key[:20] + "!!!!"
	_, err := New(cfg)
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
	busy     int // answers 503 to the next busy polls
	polls    int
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
			if !e.approved {
				writeJSON(w, http.StatusForbidden, map[string]any{"pending": true, "error": "credenza: enrollment pending the owner's approval"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"name": "laptop", "perms": []string{"mint", "proxy"}, "default_scope": "laptop-dev",
				"proxy_port": 8888, "proxy_secret": proxySecret, "unlock_hint": exampleHint,
			})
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
	go func() { done <- c.WaitApproved(ctx, time.Millisecond) }()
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
	if err := c.WaitApproved(context.Background(), time.Millisecond); err != nil {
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
