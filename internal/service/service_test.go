// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
	"github.com/dantoac/credenza/v4/internal/token"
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
	// covered, when not nil, lists the domains the CA serves: a host
	// equal to one or under one passes CheckHost, any other fails. Nil
	// serves every host.
	covered []string
	// fail, when not nil, is returned by every CheckHost: a CA failure
	// that is not about coverage.
	fail error
	// onCheck, when set, runs once in the next CheckHost: inside Mint,
	// after the view was read and before the registry insert.
	onCheck func()
}

func (f *fakeCA) CheckHost(host string) error {
	f.mu.Lock()
	fn := f.onCheck
	f.onCheck = nil
	covered, fail := f.covered, f.fail
	f.mu.Unlock()
	if fn != nil {
		fn()
	}
	if fail != nil {
		return fail
	}
	if covered == nil {
		return nil
	}
	for _, d := range covered {
		if host == d || strings.HasSuffix(host, "."+d) {
			return nil
		}
	}
	// The error ca.CheckHost returns for a name outside the constraints.
	return fmt.Errorf("CA cannot serve %s: %w", host, x509.CertificateInvalidError{
		Reason: x509.CANotAuthorizedForThisName, Detail: fmt.Sprintf("DNS name %q is not permitted by any constraint", host),
	})
}

// cover makes the CA of e serve only domains.
func (e *env) cover(domains ...string) {
	ca := e.svc.CA.(*fakeCA)
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.covered = domains
}

// fakeRefresher records Forget and answers Status from a fixed map.
type fakeRefresher struct {
	mu     sync.Mutex
	forgot []string
	status map[string]refresh.Status
}

func (f *fakeRefresher) Forget(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgot = append(f.forgot, name)
}

func (f *fakeRefresher) Status(name string) (refresh.Status, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.status[name]
	return st, ok
}

func (f *fakeRefresher) set(name string, st refresh.Status) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status[name] = st
}

func (f *fakeRefresher) forgotten() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.forgot...)
}
func (f *fakeCA) CertPEM() []byte { return nil }
func (f *fakeCA) AddDomain(d string, _ func([]byte) error) error {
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
	refresher *fakeRefresher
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
		Version:    4,
		Generation: 1,
		Writers:    map[string]store.Writer{"backend": {Epoch: 1}, "laptop": {Epoch: 1}, "worker-1": {Epoch: 1}},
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

// static is the input of a static secret.
func static(value string, b policy.Binding) SecretInput {
	return SecretInput{Value: value, Binding: b}
}

var codexBind = policy.Binding{Hosts: []string{"chatgpt.com"}, Header: "Authorization"}

// codexInput is the input of the renewable secret codex.
func codexInput() SecretInput {
	return SecretInput{
		Type: store.TypeRefresh, RefreshToken: "EXAMPLE-REFRESH-1", Profile: "chatgpt-codex",
		Meta: map[string]string{"account_id": "acct-example"}, Binding: codexBind,
	}
}

// withCodex adds the renewable secret codex, the scope codex-dev with
// the grants CODEX_TOKEN (codex) and EXAMPLE_TOKEN (example-token), and
// codex-dev to laptop's Mint.
func withCodex(d *store.Data) {
	d.Secrets["codex"] = store.Secret{
		Type: store.TypeRefresh, RefreshToken: "EXAMPLE-REFRESH-1", Profile: "chatgpt-codex",
		Meta: map[string]string{"account_id": "acct-example"}, Binding: codexBind,
	}
	sc := exampleScope("example-token")
	sc.Grants = append([]policy.Grant{{
		Env: "CODEX_TOKEN", Secret: "codex", TTLText: "1h",
		Allow: []policy.Rule{{Host: "chatgpt.com", Methods: []string{"GET", "POST"}, Paths: []string{"/"}}},
	}}, sc.Grants...)
	d.Scopes["codex-dev"] = sc
	l := d.Clients["laptop"]
	l.Mint = append(l.Mint, "codex-dev")
	d.Clients["laptop"] = l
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
	refresher := &fakeRefresher{status: map[string]refresh.Status{}}
	svc := &Service{
		State:  state.New(path, []byte(testPass), d, filepath.Join(dir, "backup"), 30, clock.Now),
		Tokens: token.NewRegistry(clock.Now),
		Audit:  log,
		CA:     &fakeCA{},
		// The test service has one closer.
		Closers: []ConnCloser{closer},
		Refresh: refresher,
		Now:     clock.Now,
	}
	return &env{svc: svc, clock: clock, closer: closer, refresher: refresher, auditPath: auditPath}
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
