// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/api"
	"github.com/dantoac/credenza/v4/internal/apiclient"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/sign"
)

// fastEnroll makes enroll poll every 10ms for the test.
func fastEnroll(t *testing.T) {
	t.Helper()
	old := enrollEvery
	enrollEvery = 10 * time.Millisecond
	t.Cleanup(func() { enrollEvery = old })
}

// enrollRun is one credenza enroll in a goroutine.
type enrollRun struct {
	io   *serveIO
	done chan int
}

func startEnroll(t *testing.T, ctx context.Context, args ...string) *enrollRun {
	t.Helper()
	r := &enrollRun{io: newServeIO("", time.Now), done: make(chan int, 1)}
	go func() { r.done <- run(ctx, append([]string{"enroll"}, args...), r.io.env) }()
	return r
}

func (r *enrollRun) wait(t *testing.T) int {
	t.Helper()
	select {
	case code := <-r.done:
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("enroll did not end within 10s")
	}
	return -1
}

var clientKeyRE = regexp.MustCompile(`client key: ([A-Z2-7-]+)\n`)

func TestEnrollFlow(t *testing.T) {
	fastEnroll(t)
	s := startServe(t, setupDir(t))
	s.ownerSetup(t)
	path := filepath.Join(t.TempDir(), "credenza", "client.json")

	r := startEnroll(t, context.Background(), "-config", path, "https://"+s.apiAddr)
	var fp string
	waitFor(t, "the approve instruction", func() bool {
		m := clientKeyRE.FindStringSubmatch(r.io.out.String())
		if m != nil && strings.Contains(r.io.out.String(), "on the credenza host run: credenza client approve <name> "+m[1]+"\n") {
			fp = m[1]
			return true
		}
		return false
	})
	serverPub := serverKey(t, s.dir, pass).Public().(ed25519.PublicKey)
	if !strings.Contains(r.io.out.String(), "server key: "+sign.Fingerprint(serverPub)+"\n") {
		t.Fatalf("stdout %q lacks the server key %s", r.io.out, sign.Fingerprint(serverPub))
	}
	assertNotExist(t, path)

	approve := map[string]any{"fingerprint": fp}
	for k, v := range laptopSpec {
		approve[k] = v
	}
	s.adminOK(t, "POST", "/v1/admin/clients/laptop/approve", approve)
	if code := r.wait(t); code != 0 {
		t.Fatalf("enroll exit %d; stderr %q", code, r.io.errb)
	}
	if !strings.Contains(r.io.errb.String(), "enrolled as laptop") {
		t.Fatalf("stderr %q does not name the client", r.io.errb)
	}

	cfg, err := apiclient.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(s.proxyAddr)
	if cfg.Name != "laptop" || cfg.ProxySecret == "" || strconv.Itoa(cfg.ProxyPort) != port ||
		cfg.UnlockHint != "credenza serve" || cfg.URL != "https://"+s.apiAddr {
		t.Fatalf("config %+v", cfg)
	}
	if cfg.ServerKey != base64.StdEncoding.EncodeToString(serverPub) {
		t.Fatal("config does not pin the server's full key")
	}
	for _, out := range []string{r.io.out.String(), r.io.errb.String()} {
		if strings.Contains(out, cfg.ProxySecret) || strings.Contains(out, cfg.Key) {
			t.Fatalf("output %q shows the proxy secret or the client key", out)
		}
	}

	// The saved configuration is a working signed client.
	c, err := apiclient.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var self struct {
		Name string `json:"name"`
	}
	if err := c.Do(context.Background(), "GET", "/v1/self", nil, &self); err != nil || self.Name != "laptop" {
		t.Fatalf("self %+v, %v", self, err)
	}
}

// privateDir returns a new directory with mode 0700; t.TempDir() may
// create a 0755 one.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "credenza")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEnrollRefusesOverwrite(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "client.json")
	const old = `{"url":"https://credenza-host:8443"}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	f := credenza(t, 1, nil, "enroll", "-config", path, "https://127.0.0.1:1")
	if !strings.Contains(f.errb.String(), "-force") || f.out.Len() != 0 {
		t.Fatalf("stdout %q, stderr %q", f.out, f.errb)
	}
	// With -force it goes on, and a failed enrollment leaves the old file.
	f = credenza(t, 1, nil, "enroll", "-config", path, "-force", "https://127.0.0.1:1")
	if !strings.Contains(f.errb.String(), "does not answer") {
		t.Fatalf("stderr %q", f.errb)
	}
	if got := readFile(t, path); got != old {
		t.Fatalf("config changed to %q", got)
	}
}

func TestEnrollInterrupted(t *testing.T) {
	fastEnroll(t)
	s := startServe(t, setupDir(t))
	path := filepath.Join(t.TempDir(), "credenza", "client.json")
	ctx, cancel := context.WithCancel(context.Background())
	r := startEnroll(t, ctx, "-config", path, "https://"+s.apiAddr)
	waitFor(t, "the approve instruction", func() bool {
		return strings.Contains(r.io.out.String(), "on the credenza host run:")
	})
	cancel()
	if code := r.wait(t); code != 1 || !strings.Contains(r.io.errb.String(), "interrupted") {
		t.Fatalf("exit %d, stderr %q", code, r.io.errb)
	}
	assertNotExist(t, path)
}

func TestEnrollUsage(t *testing.T) {
	for _, args := range [][]string{
		{"enroll"},
		{"enroll", "https://credenza-host:8443", "extra"},
		{"enroll", "-bogus", "https://credenza-host:8443"},
	} {
		credenza(t, 2, nil, args...)
	}
	dir := privateDir(t)
	f := credenza(t, 1, nil, "enroll", "-config", filepath.Join(dir, "client.json"), "http://credenza-host:8443")
	if !strings.Contains(f.errb.String(), "https://") {
		t.Fatalf("stderr %q", f.errb)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f = credenza(t, 1, nil, "enroll", "-config", filepath.Join(dir, "client.json"), "https://127.0.0.1:1")
	if !strings.Contains(f.errb.String(), "0700") {
		t.Fatalf("stderr %q", f.errb)
	}
}

// TestEnrollTargetChecks: before any network use, enroll refuses a target
// that is not a regular file even with -force, creates a missing
// directory with mode 0700, and refuses one it cannot create.
func TestEnrollTargetChecks(t *testing.T) {
	dir := privateDir(t)
	target := filepath.Join(dir, "client.json")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	f := credenza(t, 1, nil, "enroll", "-config", target, "-force", "https://127.0.0.1:1")
	if !strings.Contains(f.errb.String(), "not a regular file") || f.out.Len() != 0 {
		t.Fatalf("stdout %q, stderr %q", f.out, f.errb)
	}

	missing := filepath.Join(dir, "sub", "client.json")
	f = credenza(t, 1, nil, "enroll", "-config", missing, "https://127.0.0.1:1")
	if !strings.Contains(f.errb.String(), "does not answer") {
		t.Fatalf("stderr %q", f.errb)
	}
	fi, err := os.Stat(filepath.Dir(missing))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("directory not created 0700 before the network use: %v, %v", fi, err)
	}

	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	f = credenza(t, 1, nil, "enroll", "-config", filepath.Join(locked, "credenza", "client.json"), "https://127.0.0.1:1")
	if strings.Contains(f.errb.String(), "does not answer") || f.out.Len() != 0 {
		t.Fatalf("stdout %q, stderr %q: want a refusal before the network use", f.out, f.errb)
	}
}

// TestEnrollFileAppearsDuringWait: a configuration created at the path
// during the wait is not replaced without -force.
func TestEnrollFileAppearsDuringWait(t *testing.T) {
	fastEnroll(t)
	s := startServe(t, setupDir(t))
	s.ownerSetup(t)
	path := filepath.Join(privateDir(t), "client.json")

	r := startEnroll(t, context.Background(), "-config", path, "https://"+s.apiAddr)
	var fp string
	waitFor(t, "the approve instruction", func() bool {
		m := clientKeyRE.FindStringSubmatch(r.io.out.String())
		if m != nil && strings.Contains(r.io.out.String(), "on the credenza host run:") {
			fp = m[1]
			return true
		}
		return false
	})
	const other = `{"url":"https://credenza-host:8443"}`
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	approve := map[string]any{"fingerprint": fp}
	for k, v := range laptopSpec {
		approve[k] = v
	}
	s.adminOK(t, "POST", "/v1/admin/clients/laptop/approve", approve)
	if code := r.wait(t); code != 1 || !strings.Contains(r.io.errb.String(), "-force") {
		t.Fatalf("exit %d, stderr %q", code, r.io.errb)
	}
	if got := readFile(t, path); got != other {
		t.Fatalf("config replaced with %q", got)
	}
}

// TestEnrollTimeout: enroll stops waiting before serve forgets the
// pending key, and its message keeps the last failed attempt.
func TestEnrollTimeout(t *testing.T) {
	if enrollTimeout >= service.PendingTTL {
		t.Fatalf("enrollTimeout %v is not shorter than the server's PendingTTL %v", enrollTimeout, service.PendingTTL)
	}
	want := fmt.Sprintf("not approved within %v; run credenza enroll again", enrollTimeout)
	if got := notApproved(&apiclient.WaitEndedError{Err: context.DeadlineExceeded}).Error(); got != want {
		t.Fatalf("notApproved = %q, want %q", got, want)
	}
	last := errors.New("credenza at https://credenza-host:8443: EOF")
	got := notApproved(&apiclient.WaitEndedError{Err: context.DeadlineExceeded, Last: last}).Error()
	if got != fmt.Sprintf("not approved within %v; last attempt: %v; run credenza enroll again", enrollTimeout, last) {
		t.Fatalf("notApproved = %q", got)
	}
	// The message takes the last attempt from the error's fields, not
	// from its text.
	wrapped := fmt.Errorf("wait: %w", context.DeadlineExceeded)
	got = notApproved(&apiclient.WaitEndedError{Err: wrapped, Last: last}).Error()
	if got != fmt.Sprintf("not approved within %v; last attempt: %v; run credenza enroll again", enrollTimeout, last) {
		t.Fatalf("notApproved = %q", got)
	}
}

// approveEnroll waits for the approve instruction of r and approves its
// key as laptop on s.
func approveEnroll(t *testing.T, s *served, r *enrollRun) {
	t.Helper()
	var fp string
	waitFor(t, "the approve instruction", func() bool {
		m := clientKeyRE.FindStringSubmatch(r.io.out.String())
		if m != nil && strings.Contains(r.io.out.String(), "on the credenza host run:") {
			fp = m[1]
			return true
		}
		return false
	})
	approve := map[string]any{"fingerprint": fp}
	for k, v := range laptopSpec {
		approve[k] = v
	}
	s.adminOK(t, "POST", "/v1/admin/clients/laptop/approve", approve)
}

// TestEnrollDirSyncWarning: a directory sync that fails after the file
// is in place is a warning; enroll succeeds.
func TestEnrollDirSyncWarning(t *testing.T) {
	fastEnroll(t)
	old := saveConfig
	saveConfig = func(cfg *apiclient.Config, path string) error {
		if err := cfg.Save(path); err != nil {
			return err
		}
		return &apiclient.DirSyncError{Dir: filepath.Dir(path), Err: errors.New("sync failed")}
	}
	t.Cleanup(func() { saveConfig = old })
	s := startServe(t, setupDir(t))
	s.ownerSetup(t)
	path := filepath.Join(privateDir(t), "client.json")

	r := startEnroll(t, context.Background(), "-config", path, "https://"+s.apiAddr)
	approveEnroll(t, s, r)
	if code := r.wait(t); code != 0 {
		t.Fatalf("enroll exit %d; stderr %q", code, r.io.errb)
	}
	errb := r.io.errb.String()
	if !strings.Contains(errb, "credenza: warning: client configuration saved, but syncing its directory") ||
		!strings.Contains(errb, "enrolled as laptop") {
		t.Fatalf("stderr %q", errb)
	}
	if _, err := apiclient.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
}

// TestEnrollBadAnswer: a 2xx answer that does not decode ends enroll
// with the bad answer, not with the misleading cannot-reach note.
func TestEnrollBadAnswer(t *testing.T) {
	old := enrollTimeout
	enrollTimeout = 500 * time.Millisecond
	t.Cleanup(func() { enrollTimeout = old })
	_, identity, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := api.Certificate(identity, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fp := sign.Fingerprint(identity.Public().(ed25519.PublicKey))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/enroll":
			w.WriteHeader(http.StatusAccepted)
			fmt.Fprintf(w, `{"server":%q}`, fp)
		case "/v1/self":
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, "canary-peer-text")
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	path := filepath.Join(privateDir(t), "client.json")
	f := credenza(t, 1, nil, "enroll", "-config", path, srv.URL)
	if got := f.errb.String(); strings.Contains(got, "cannot reach") || !strings.Contains(got, "answer is not the expected JSON") {
		t.Fatalf("stderr %q, want the bad answer and no cannot-reach note", got)
	} else if strings.Contains(got, "canary") || strings.Contains(got, "invalid character") {
		t.Fatalf("stderr quotes peer body text: %q", got)
	}
	assertNotExist(t, path)
}

// TestEnrollNotesUnreachable: when the credenza stops during the wait,
// enroll says so once on stderr and keeps waiting.
func TestEnrollNotesUnreachable(t *testing.T) {
	fastEnroll(t)
	s := startServe(t, setupDir(t))
	s.ownerSetup(t)
	path := filepath.Join(privateDir(t), "client.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := startEnroll(t, ctx, "-config", path, "https://"+s.apiAddr)
	waitFor(t, "the wait", func() bool { return strings.Contains(r.io.out.String(), "waiting up to") })
	s.stop()
	note := regexp.MustCompile(`^credenza: cannot reach https://` + regexp.QuoteMeta(s.apiAddr) +
		` \([^()\n]+\); still waiting until \d\d:\d\d:\d\d\n$`)
	waitFor(t, "the note", func() bool { return r.io.errb.String() != "" })
	time.Sleep(20 * enrollEvery)
	select {
	case code := <-r.done:
		t.Fatalf("enroll ended with %d; stderr %q", code, r.io.errb)
	default:
	}
	if got := r.io.errb.String(); !note.MatchString(got) {
		t.Fatalf("stderr %q, want one note", got)
	}
	cancel()
	if code := r.wait(t); code != 1 {
		t.Fatalf("exit %d", code)
	}
}

// TestEnrollBackendWithoutProxyAgainstServe: a client approved without the
// proxy permission enrolls, and its configuration holds no proxy secret.
func TestEnrollBackendWithoutProxyAgainstServe(t *testing.T) {
	fastEnroll(t)
	s := startServe(t, setupDir(t))
	s.ownerSetup(t)
	path := filepath.Join(t.TempDir(), "credenza", "client.json")
	r := startEnroll(t, context.Background(), "-config", path, "https://"+s.apiAddr)
	var fp string
	waitFor(t, "the approve instruction", func() bool {
		m := clientKeyRE.FindStringSubmatch(r.io.out.String())
		if m != nil {
			fp = m[1]
		}
		return m != nil
	})
	s.adminOK(t, "POST", "/v1/admin/clients/backend/approve", map[string]any{
		"fingerprint": fp, "perms": []string{"mint", "scopes", "hosts"}, "mint": []string{"laptop-dev"},
		"default_scope": "laptop-dev", "scope_prefix": "pool/", "scope_secrets": []string{"example-token"}, "host_prefix": "pool-",
	})
	if code := r.wait(t); code != 0 {
		t.Fatalf("enroll exit %d; stderr %q", code, r.io.errb)
	}
	cfg, err := apiclient.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Name != "backend" || cfg.ProxySecret != "" {
		t.Fatalf("config %+v", cfg)
	}
	// run needs the proxy: a client without it says so, before any request.
	io := newServeIO("", time.Now)
	if code := run(context.Background(), []string{"run", "-config", path, "--", "env"}, io.env); code == 0 || !strings.Contains(io.errb.String(), "no proxy access") {
		t.Fatalf("run of a client without proxy: exit %d, stderr %q", code, io.errb)
	}
}
