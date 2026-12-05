// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/apiclient"
	"github.com/dantoac/credenza/internal/sign"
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
