// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/state"
	"github.com/dantoac/credenza/internal/store"
	"github.com/dantoac/credenza/internal/token"
)

const testPass = "EXAMPLE-NOT-A-SECRET-1"

func TestMain(m *testing.M) {
	store.DefaultIterations = store.MinIterations
	os.Exit(m.Run())
}

// testClock is a settable clock shared by the service and its registry.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeCA struct {
	mu      sync.Mutex
	domains []string
	// onCheck, when set, runs once in the next CheckHost: inside Mint,
	// after the view was read and before the registry insert.
	onCheck func()
}

func (f *fakeCA) CheckHost(string) error {
	f.mu.Lock()
	fn := f.onCheck
	f.onCheck = nil
	f.mu.Unlock()
	if fn != nil {
		fn()
	}
	return nil
}
func (f *fakeCA) CertPEM() []byte { return nil }
func (f *fakeCA) AddDomain(d string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domains = append(f.domains, d)
	return nil
}

type fakeCloser struct {
	mu     sync.Mutex
	closed []string
}

func (f *fakeCloser) CloseClient(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, name)
}

func (f *fakeCloser) names() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.closed...)
}

type env struct {
	svc       *Service
	clock     *testClock
	closer    *fakeCloser
	auditPath string
}

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func keyString(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

func proxySecret(t *testing.T) string {
	t.Helper()
	s, err := client.NewProxySecret()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func exampleScope(secret string) policy.Scope {
	return policy.Scope{Grants: []policy.Grant{{
		Env:     "EXAMPLE_TOKEN",
		Secret:  secret,
		TTLText: "1h",
		Allow:   []policy.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Paths: []string{"/"}}},
	}}}
}

// baseData has two secrets, the scopes laptop-dev and shared, and the
// clients backend (mint, scopes, hosts), laptop (mint, proxy) and
// worker-1 (proxy, accepts laptop).
func baseData(t *testing.T) *store.Data {
	t.Helper()
	bind := policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"}
	return &store.Data{
		Version: 3,
		Secrets: map[string]store.Secret{
			"example-token": {Value: "canary-1", Binding: bind},
			"other-token":   {Value: "canary-2", Binding: bind},
		},
		Scopes: map[string]policy.Scope{
			"laptop-dev": exampleScope("example-token"),
			"shared":     exampleScope("other-token"),
		},
		Clients: map[string]client.Client{
			"backend": {
				Key: keyString(newKey(t)), Perms: []client.Perm{client.Mint, client.Scopes, client.Hosts},
				Mint: []string{"laptop-dev"}, ScopePrefix: "pool/", ScopeSecrets: []string{"example-token"},
				HostPrefix: "pool-", CreatedBy: "owner",
			},
			"laptop": {
				Key: keyString(newKey(t)), ProxySecret: proxySecret(t), Perms: []client.Perm{client.Mint, client.Proxy},
				Mint: []string{"laptop-dev"}, DefaultScope: "laptop-dev", CreatedBy: "owner",
			},
			"worker-1": {
				Key: keyString(newKey(t)), ProxySecret: proxySecret(t), Perms: []client.Perm{client.Proxy},
				Accept: []string{"laptop"}, CreatedBy: "owner",
			},
		},
	}
}

func newEnv(t *testing.T) *env {
	return newEnvWith(t, func(*store.Data) {})
}

// newEnvWith saves baseData, changed by edit, and returns a service over it.
func newEnvWith(t *testing.T, edit func(d *store.Data)) *env {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "store.enc")
	d := baseData(t)
	edit(d)
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(path, d, testPass); err != nil {
		t.Fatal(err)
	}
	clock := &testClock{t: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)}
	auditPath := filepath.Join(dir, "audit.log")
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	closer := &fakeCloser{}
	svc := &Service{
		State:  state.New(path, []byte(testPass), d, filepath.Join(dir, "backup"), 30, clock.Now),
		Tokens: token.NewRegistry(clock.Now),
		Audit:  log,
		CA:     &fakeCA{},
		// The test service has one closer.
		Closers: []ConnCloser{closer},
		Now:     clock.Now,
	}
	return &env{svc: svc, clock: clock, closer: closer, auditPath: auditPath}
}

func (e *env) events(t *testing.T) []audit.Event {
	t.Helper()
	f, err := os.Open(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []audit.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("audit line %q: %v", sc.Text(), err)
		}
		out = append(out, ev)
	}
	return out
}

// lastEvent returns the last audit event named name.
func (e *env) lastEvent(t *testing.T, name string) audit.Event {
	t.Helper()
	evs := e.events(t)
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Event == name {
			return evs[i]
		}
	}
	t.Fatalf("no audit event %q in %+v", name, evs)
	return audit.Event{}
}

func as(name string) Principal { return Principal{Name: name} }
