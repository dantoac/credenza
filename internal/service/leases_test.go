// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
	"github.com/dantoac/credenza/v4/internal/token"
)

func TestMintNeedsMintPerm(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Mint(as("worker-1"), MintRequest{Scope: "laptop-dev"})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("Mint by a proxy-only client: %v, want ErrForbidden", err)
	}
	if ev := e.lastEvent(t, "mint"); ev.Decision != "deny" || ev.Actor != "worker-1" {
		t.Fatalf("audit %+v, want deny by worker-1", ev)
	}
}

func TestMintScopeNotInList(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "shared"})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("Mint of a scope not in Mint: %v, want ErrForbidden", err)
	}
	ev := e.lastEvent(t, "mint")
	if ev.Decision != "deny" || ev.Reason != "scope" || ev.Actor != "laptop" || ev.Scope != "shared" {
		t.Fatalf("audit %+v, want deny reason scope by laptop for shared", ev)
	}
}

func TestMintPresenterMustAccept(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Mint(as("backend"), MintRequest{Scope: "laptop-dev", Presenters: []string{"worker-1"}})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("Mint for a presenter that does not accept backend: %v, want ErrForbidden", err)
	}
	if ev := e.lastEvent(t, "mint"); ev.Decision != "deny" || ev.Reason != "presenter" {
		t.Fatalf("audit %+v, want deny reason presenter", ev)
	}
	// A presenter without proxy is refused the same way.
	_, err = e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"backend"}})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("Mint for a presenter without proxy: %v, want ErrForbidden", err)
	}
}

func TestMintForAcceptingPresenter(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tokens) != 1 || res.Tokens[0].Env != "EXAMPLE_TOKEN" {
		t.Fatalf("tokens %+v, want one EXAMPLE_TOKEN", res.Tokens)
	}
	sc, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token)
	if !ok || sc.Self || sc.ScopeName != "laptop-dev" || !slices.Equal(sc.Presenters, []string{"worker-1"}) {
		t.Fatalf("lookup %+v %v, want laptop-dev for worker-1", sc, ok)
	}
	if !res.Expires.Equal(e.clock.Now().Add(time.Hour)) {
		t.Fatalf("expires %v, want the grant TTL", res.Expires)
	}
	ev := e.lastEvent(t, "mint")
	if ev.Decision != "allow" || ev.Lease != res.Lease || ev.Actor != "laptop" || ev.Secret != "example-token" {
		t.Fatalf("audit %+v, want allow with the lease", ev)
	}
}

func TestMintSelfNeedsProxyPerm(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Mint(as("backend"), MintRequest{Scope: "laptop-dev"})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("self Mint without proxy: %v, want ErrForbidden", err)
	}
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"laptop"}})
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token)
	if !ok || !sc.Self {
		t.Fatalf("lookup %+v %v, want a Self lease", sc, ok)
	}
	if !res.Expires.Equal(e.clock.Now().Add(DefaultMaxSelf)) {
		t.Fatalf("expires %v, want now + DefaultMaxSelf", res.Expires)
	}
}

func TestMintEnvs(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Envs: []string{"A", "B", "C", "D"}}); !errors.Is(err, ErrUsage) {
		t.Fatalf("four envs: %v, want ErrUsage", err)
	}
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Envs: []string{"MISSING"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("env with no grant: %v, want ErrForbidden", err)
	}
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Envs: []string{"EXAMPLE_TOKEN"}}); err != nil {
		t.Fatal(err)
	}
}

func TestMintUncoveredHost(t *testing.T) {
	e := newEnv(t)
	e.cover("other.example.com")
	_, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "laptop-dev"})
	var unc *UncoveredError
	if !errors.As(err, &unc) || unc.Host != "api.example.com" || !errors.Is(err, ErrUsage) {
		t.Fatalf("Mint with an uncovered host = %v, want *UncoveredError for api.example.com wrapping ErrUsage", err)
	}
	if want := "host api.example.com is not covered by the CA; run: credenza ca add-domain api.example.com"; err.Error() != want {
		t.Fatalf("Mint error = %q, want %q", err, want)
	}
}

func TestRenewUncoveredHost(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	e.cover("other.example.com")
	_, err = e.svc.Renew(as("laptop"), res.Lease)
	var unc *UncoveredError
	if !errors.As(err, &unc) || unc.Host != "api.example.com" || !errors.Is(err, ErrUsage) {
		t.Fatalf("Renew with an uncovered host = %v, want *UncoveredError for api.example.com wrapping ErrUsage", err)
	}
	if want := "host api.example.com is not covered by the CA; run: credenza ca add-domain api.example.com"; err.Error() != want {
		t.Fatalf("Renew error = %q, want %q", err, want)
	}
}

func TestRenewRevokeByOtherIsNotFound(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(as("backend"), res.Lease); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Renew by another client: %v, want ErrNotFound", err)
	}
	if err := e.svc.Revoke(as("backend"), res.Lease); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Revoke by another client: %v, want ErrNotFound", err)
	}
	if err := e.svc.Revoke(as("laptop"), "ls_unknown"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Revoke of an unknown lease: %v, want ErrNotFound", err)
	}
	e.clock.Add(time.Minute)
	exp, err := e.svc.Renew(as("laptop"), res.Lease)
	if err != nil || !exp.Equal(e.clock.Now().Add(time.Hour)) {
		t.Fatalf("Renew by its owner: %v %v", exp, err)
	}
	if err := e.svc.Revoke(as("laptop"), res.Lease); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.Leases(as("laptop")); len(got) != 0 {
		t.Fatalf("leases after revoke: %+v", got)
	}
}

func TestRenewSelfLeaseConflict(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(as("laptop"), res.Lease); !errors.Is(err, ErrConflict) {
		t.Fatalf("Renew of a self lease: %v, want ErrConflict", err)
	}
}

func TestMintSelfMixedWithOthersRefused(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"laptop", "worker-1"}})
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("lease for itself and others: %v, want ErrUsage", err)
	}
}

func TestRenewRechecksPresenters(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	// The owner narrows worker-1 to accept nobody. The proxy checks Accept
	// on every request, so ClientSet leaves the lease; Renew ends it.
	spec := client.Spec{Perms: []client.Perm{client.Proxy}}
	if err := e.svc.ClientSet(OwnerPrincipal, "worker-1", spec); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(as("laptop"), res.Lease); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Renew for a presenter that no longer accepts: %v, want ErrForbidden", err)
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); ok {
		t.Fatal("lease still live after a refused renew")
	}
}

func TestRenewRevokesWhenPresenterGone(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	// Changed behind the service's back, as another credenza process could.
	if _, err := e.svc.State.Apply(func(d *store.Data) error {
		w := d.Clients["worker-1"]
		w.Accept = nil
		d.Clients["worker-1"] = w
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(as("laptop"), res.Lease); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Renew for a presenter that no longer accepts: %v, want ErrForbidden", err)
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); ok {
		t.Fatal("lease still live after a refused renew")
	}
	if ev := e.lastEvent(t, "renew"); ev.Reason != "presenter" {
		t.Fatalf("audit %+v, want deny reason presenter", ev)
	}
}

func TestRenewAfterLosingMintOrScope(t *testing.T) {
	cases := map[string]struct {
		edit   func(c *client.Client)
		reason string
	}{
		"mint":  {func(c *client.Client) { c.Perms = []client.Perm{client.Proxy}; c.Mint, c.DefaultScope = nil, "" }, "perm"},
		"scope": {func(c *client.Client) { c.Mint, c.DefaultScope = nil, "" }, "scope"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
			if err != nil {
				t.Fatal(err)
			}
			// Changed behind the service, so only Renew can notice.
			if _, err := e.svc.State.Apply(func(d *store.Data) error {
				c := d.Clients["laptop"]
				tc.edit(&c)
				d.Clients["laptop"] = c
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.Renew(as("laptop"), res.Lease); !errors.Is(err, ErrForbidden) {
				t.Fatalf("Renew: %v, want ErrForbidden", err)
			}
			if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); ok {
				t.Fatal("lease still live after a refused renew")
			}
			if ev := e.lastEvent(t, "renew"); ev.Decision != "deny" || ev.Reason != tc.reason {
				t.Fatalf("audit %+v, want deny reason %s", ev, tc.reason)
			}
		})
	}
}

func TestMintNonexistentPresenter(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"nobody"}})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("Mint for a client that does not exist: %v, want ErrForbidden", err)
	}
	if ev := e.lastEvent(t, "mint"); ev.Reason != "presenter" {
		t.Fatalf("audit %+v, want deny reason presenter", ev)
	}
}

// TestMintRacesClientRemove removes laptop while its Mint is between the
// checks and the registry insert: the new lease must not survive. The
// -race run also interleaves concurrent mints with the removal.
func TestMintRacesClientRemove(t *testing.T) {
	e := newEnv(t)
	e.svc.CA.(*fakeCA).onCheck = func() {
		if err := e.svc.ClientRemove(OwnerPrincipal, "laptop"); err != nil {
			t.Error(err)
		}
	}
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Mint racing the removal: %v, want ErrForbidden", err)
	}
	if got := e.svc.Tokens.Leases("laptop"); len(got) != 0 {
		t.Fatalf("%d leases of the removed laptop survived", len(got))
	}

	e = newEnv(t)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
			}
		}()
	}
	if err := e.svc.ClientRemove(OwnerPrincipal, "laptop"); err != nil {
		t.Fatal(err)
	}
	close(stop)
	wg.Wait()
	if got := e.svc.Tokens.Leases("laptop"); len(got) != 0 {
		t.Fatalf("%d leases of the removed laptop survived", len(got))
	}
}

// TestMintRacesScopeAndSecretChange changes the scope or the secret's
// binding while Mint is between its checks and the registry insert: the
// lease minted under the old content must not survive.
func TestMintRacesScopeAndSecretChange(t *testing.T) {
	narrower := exampleScope("example-token")
	narrower.Grants[0].Allow[0].Methods = []string{"HEAD"}
	denyAdmin := bind
	denyAdmin.DenyPaths = []string{"/admin/"}
	changes := map[string]func(s *Service) error{
		"scope": func(s *Service) error { return s.ScopePut(OwnerPrincipal, "laptop-dev", narrower) },
		"secret": func(s *Service) error {
			return s.SecretSet(OwnerPrincipal, "example-token", static("canary-3", denyAdmin), true)
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.svc.CA.(*fakeCA).onCheck = func() {
				if err := change(e.svc); err != nil {
					t.Error(err)
				}
			}
			if _, err := e.svc.Mint(as("laptop"), MintRequest{}); !errors.Is(err, ErrConflict) {
				t.Fatalf("Mint racing the change: %v, want ErrConflict", err)
			}
			if got := e.svc.Tokens.Leases("laptop"); len(got) != 0 {
				t.Fatalf("%d leases minted under the old content survived", len(got))
			}
		})
	}
}

// TestMintRacesSnapshotApply changes the scope through ApplySnapshot while
// a Self Mint of it is between its checks and the registry insert.
func TestMintRacesSnapshotApply(t *testing.T) {
	e := proxyBackend(t)
	changed := exampleScope("example-token")
	changed.Grants[0].Allow[0].Paths = []string{"/v1/"}
	e.svc.CA.(*fakeCA).onCheck = func() {
		set := map[string]policy.Scope{"pool/a": changed, "pool/b": exampleScope("example-token")}
		if _, err := setScopes(e, as("backend"), set); err != nil {
			t.Error(err)
		}
	}
	if _, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("Mint racing ApplySnapshot: %v, want ErrConflict", err)
	}
	if got := e.svc.Tokens.Leases("backend"); len(got) != 0 {
		t.Fatalf("%d leases minted under the old scope survived", len(got))
	}
}

func TestMintCarriesSecretMeta(t *testing.T) {
	e := newEnvWith(t, withCodex)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "codex-dev"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]SecretMeta{
		"CODEX_TOKEN":   {Type: store.TypeRefresh, Profile: "chatgpt-codex", Meta: map[string]string{"account_id": "acct-example"}},
		"EXAMPLE_TOKEN": {Type: store.TypeStatic},
	}
	if !reflect.DeepEqual(res.Secrets, want) {
		t.Fatalf("Secrets = %+v, want %+v", res.Secrets, want)
	}
	// The metadata is a copy.
	res.Secrets["CODEX_TOKEN"].Meta["account_id"] = "changed"
	if e.svc.State.View().Secrets["codex"].Meta["account_id"] != "acct-example" {
		t.Fatal("MintResult shares the stored meta map")
	}
	// Envs narrow Secrets too.
	res, err = e.svc.Mint(as("laptop"), MintRequest{Scope: "codex-dev", Envs: []string{"EXAMPLE_TOKEN"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Secrets) != 1 || res.Secrets["EXAMPLE_TOKEN"].Type != store.TypeStatic {
		t.Fatalf("Secrets with envs = %+v", res.Secrets)
	}
}

func TestMintNeedsLoginRefused(t *testing.T) {
	e := newEnvWith(t, withCodex)
	e.refresher.set("codex", refresh.Status{State: "needs-login", LastError: "invalid_grant"})
	_, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "codex-dev"})
	if !errors.Is(err, ErrConflict) || err.Error() != "secret codex needs a new login" {
		t.Fatalf("Mint with codex in needs-login: %v, want ErrConflict \"secret codex needs a new login\"", err)
	}
	if got := e.svc.Tokens.Leases("laptop"); len(got) != 0 {
		t.Fatalf("%d leases minted", len(got))
	}
	ev := e.lastEvent(t, "mint")
	if ev.Decision != "deny" || ev.Reason != "needs-login" || ev.Secret != "codex" || ev.Scope != "codex-dev" {
		t.Fatalf("audit %+v, want mint deny needs-login for codex", ev)
	}
	// A mint narrowed to grants without codex goes through.
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "codex-dev", Envs: []string{"EXAMPLE_TOKEN"}}); err != nil {
		t.Fatalf("Mint without the codex grant: %v", err)
	}
	// Other states mint.
	for _, st := range []string{"idle", "ok", "retrying"} {
		e.refresher.set("codex", refresh.Status{State: st})
		if _, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "codex-dev"}); err != nil {
			t.Fatalf("Mint in state %s: %v", st, err)
		}
	}
}

const (
	opA = "0123456789abcdef0123456789abcdef"
	opB = "fedcba9876543210fedcba9876543210"
)

// withWorker2 adds worker-2, a proxy client that accepts laptop.
func withWorker2(d *store.Data) {
	secret, err := client.NewProxySecret()
	if err != nil {
		panic(err)
	}
	d.Clients["worker-2"] = client.Client{
		ProxySecret: secret, Perms: []client.Perm{client.Proxy}, Accept: []string{"laptop"}, CreatedBy: "owner",
	}
}

func TestMintRepeatedOperationIDReturnsSameLease(t *testing.T) {
	e := newEnv(t)
	req := MintRequest{Presenters: []string{"worker-1"}, OperationID: opA}
	first, err := e.svc.Mint(as("laptop"), req)
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.Mint(as("laptop"), req)
	if err != nil {
		t.Fatal(err)
	}
	if again.Lease != first.Lease || !reflect.DeepEqual(again.Tokens, first.Tokens) ||
		!again.Expires.Equal(first.Expires) || !reflect.DeepEqual(again.Secrets, first.Secrets) {
		t.Fatalf("replay %+v, want the first lease %+v", again, first)
	}
	if n := len(e.svc.Tokens.Leases("laptop")); n != 1 {
		t.Fatalf("laptop has %d leases, want 1", n)
	}
	if ev := e.lastEvent(t, "mint"); ev.Decision != "allow" || ev.Lease != first.Lease || ev.Reason != "replay" {
		t.Fatalf("audit %+v, want an allow replay of the lease", ev)
	}
	// The default scope resolves before the comparison: naming it is the
	// same request.
	named := req
	named.Scope = "laptop-dev"
	if res, err := e.svc.Mint(as("laptop"), named); err != nil || res.Lease != first.Lease {
		t.Fatalf("replay naming the default scope: %+v, %v", res, err)
	}
	// Without an operation id every mint is new.
	plain, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil || plain.Lease == first.Lease {
		t.Fatalf("mint without an operation id: %+v, %v", plain, err)
	}
}

func TestMintOperationIDInvalid(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"x", "0123456789ABCDEF0123456789ABCDEF", opA + "0", opA[:31]} {
		if _, err := e.svc.Mint(as("laptop"), MintRequest{OperationID: id}); !errors.Is(err, ErrUsage) {
			t.Fatalf("operation id %q: %v, want ErrUsage", id, err)
		}
	}
}

func TestMintConcurrentSameOperationIDMintsOnce(t *testing.T) {
	e := newEnv(t)
	req := MintRequest{Presenters: []string{"worker-1"}, OperationID: opA}
	const n = 8
	leases := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := e.svc.Mint(as("laptop"), req)
			leases[i], errs[i] = res.Lease, err
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil || leases[i] != leases[0] {
			t.Fatalf("mint %d: %q %v, want lease %q", i, leases[i], errs[i], leases[0])
		}
	}
	if got := e.svc.Tokens.Leases("laptop"); len(got) != 1 {
		t.Fatalf("%d leases minted, want 1", len(got))
	}
}

func TestMintOperationIDConflict(t *testing.T) {
	e := newEnvWith(t, withWorker2)
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}, OperationID: opA}); err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]MintRequest{
		"presenters": {Presenters: []string{"worker-2"}, OperationID: opA},
		"envs":       {Presenters: []string{"worker-1"}, Envs: []string{"OTHER"}, OperationID: opA},
		"self":       {OperationID: opA},
	} {
		_, err := e.svc.Mint(as("laptop"), req)
		if name == "envs" {
			// An env the scope lacks is refused before the id is read.
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("%s: %v, want ErrForbidden", name, err)
			}
			continue
		}
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v, want ErrConflict", name, err)
		}
		if ev := e.lastEvent(t, "mint"); ev.Decision != "deny" || ev.Reason != "operation" {
			t.Fatalf("audit %+v, want deny reason operation", ev)
		}
	}
	if n := len(e.svc.Tokens.Leases("laptop")); n != 1 {
		t.Fatalf("laptop has %d leases, want 1", n)
	}
}

func TestMintReorderedPresentersSameBody(t *testing.T) {
	e := newEnvWith(t, withWorker2)
	first, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1", "worker-2"}, OperationID: opA})
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-2", "worker-1", "worker-2"}, OperationID: opA})
	if err != nil || again.Lease != first.Lease {
		t.Fatalf("reordered presenters: %+v, %v; want lease %s", again, err, first.Lease)
	}
	// A Self lease named with or without the owner is one request.
	self, err := e.svc.Mint(as("laptop"), MintRequest{OperationID: opB})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"laptop"}, OperationID: opB}); err != nil || res.Lease != self.Lease {
		t.Fatalf("self lease naming the owner: %+v, %v; want lease %s", res, err, self.Lease)
	}
}

func TestMintReplayAfterRevocation(t *testing.T) {
	e := newEnv(t)
	req := MintRequest{Presenters: []string{"worker-1"}, OperationID: opA}
	first, err := e.svc.Mint(as("laptop"), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Revoke(as("laptop"), first.Lease); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.Mint(as("laptop"), req)
	if !errors.Is(err, ErrNotFound) || len(res.Tokens) != 0 {
		t.Fatalf("replay after revoke: %+v, %v; want ErrNotFound and no token", res, err)
	}
	if ev := e.lastEvent(t, "mint"); ev.Decision != "deny" || ev.Reason != "gone" {
		t.Fatalf("audit %+v, want deny reason gone", ev)
	}
	// After the tokens expire the replay is gone too.
	second, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}, OperationID: opB})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(2 * time.Hour)
	if res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}, OperationID: opB}); !errors.Is(err, ErrNotFound) || res.Lease == second.Lease {
		t.Fatalf("replay after expiry: %+v, %v; want ErrNotFound", res, err)
	}
}

// TestMintOperationIDRegistryTTL: the record of an operation id lasts
// the max session after its mint; after that the id mints anew.
func TestMintOperationIDRegistryTTL(t *testing.T) {
	e := newEnv(t)
	req := MintRequest{Presenters: []string{"worker-1"}, OperationID: opA}
	first, err := e.svc.Mint(as("laptop"), req)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(DefaultMaxSession - time.Minute)
	if _, err := e.svc.Mint(as("laptop"), req); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replay inside the max session: %v, want ErrNotFound", err)
	}
	e.clock.Add(time.Minute)
	res, err := e.svc.Mint(as("laptop"), req)
	if err != nil || res.Lease == first.Lease {
		t.Fatalf("mint after the record expired: %+v, %v; want a new lease", res, err)
	}
}

// TestMintRetryAfterCredenzaRestart: a restart empties the registry, so
// the same operation id mints a new lease and the old tokens are dead.
func TestMintRetryAfterCredenzaRestart(t *testing.T) {
	e := newEnv(t)
	req := MintRequest{Presenters: []string{"worker-1"}, OperationID: opA}
	first, err := e.svc.Mint(as("laptop"), req)
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Tokens = token.NewRegistry(e.clock.Now)
	res, err := e.svc.Mint(as("laptop"), req)
	if err != nil || res.Lease == first.Lease {
		t.Fatalf("mint after a restart: %+v, %v; want a new lease", res, err)
	}
	if _, ok := e.svc.Tokens.Lookup(first.Tokens[0].Token); ok {
		t.Fatal("a token from before the restart is live")
	}
}

func TestLeaseListingHasOperationID(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}, OperationID: opA})
	if err != nil {
		t.Fatal(err)
	}
	got := e.svc.Leases(as("laptop"))
	if len(got) != 1 || got[0].Lease != res.Lease || got[0].OperationID != opA || !got[0].Created.Equal(e.clock.Now()) {
		t.Fatalf("leases %+v, want the operation id and the mint time", got)
	}
}

// TestScopeContentHashRejectsMutation: a renew checks the scope's content
// hash against the one minted. A scope changed behind the service (no
// verb can change a leased one) ends the lease.
func TestScopeContentHashRejectsMutation(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(as("laptop"), res.Lease); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.State.Apply(func(d *store.Data) error {
		sc := exampleScope("example-token")
		sc.Grants[0].Allow[0].Paths = []string{"/v1/"}
		d.Scopes["laptop-dev"] = sc
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Renew(as("laptop"), res.Lease); !errors.Is(err, ErrConflict) {
		t.Fatalf("renew after the scope changed: %v, want ErrConflict", err)
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); ok {
		t.Fatal("the lease outlived a change of its revision")
	}
	if ev := e.lastEvent(t, "renew"); ev.Decision != "deny" || ev.Reason != "revision" {
		t.Fatalf("audit %+v, want deny reason revision", ev)
	}
}

// hookedNow returns now that calls hook once, the first time it is read
// after arm is set.
func hookedNow(now func() time.Time, arm *atomic.Bool, hook func()) func() time.Time {
	var once sync.Once
	return func() time.Time {
		if arm.Load() {
			once.Do(hook)
		}
		return now()
	}
}

// TestMintRacesSnapshotRemoval: a snapshot apply that removes pool/a
// reads which scopes hold leases, and a mint of pool/a runs at that
// moment. Either the mint comes first and the apply keeps pool/a for its
// lease, or the apply comes first and the mint is refused: never a lease
// handed out on a removed revision.
func TestMintRacesSnapshotRemoval(t *testing.T) {
	e := proxyBackend(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	var arm atomic.Bool
	type minted struct {
		res MintResult
		err error
	}
	done := make(chan minted, 1)
	// The state's clock is read once in an apply: to name the backup copy,
	// after the change is decided and saved and before it is published.
	// The mint starts there and gets a moment to finish.
	dir := filepath.Dir(e.auditPath)
	e.svc.State = state.New(filepath.Join(dir, "store.enc"), []byte(testPass), e.svc.State.View(),
		filepath.Join(dir, "backup"), 30, hookedNow(e.clock.Now, &arm, func() {
			go func() {
				res, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a"})
				done <- minted{res, err}
			}()
			select {
			case m := <-done:
				done <- m
			case <-time.After(200 * time.Millisecond):
			}
		}))
	arm.Store(true)
	res, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/b": exampleScope("example-token")})
	if err != nil {
		t.Fatal(err)
	}
	m := <-done
	_, kept := e.svc.State.View().Scopes["pool/a"]
	if m.err == nil {
		if !kept || !slices.Equal(res.Retained, []string{"pool/a"}) {
			t.Fatalf("a lease of pool/a was handed out, but the apply removed it (retained %v)", res.Retained)
		}
		if _, ok := e.svc.Tokens.Lookup(m.res.Tokens[0].Token); !ok {
			t.Fatal("the lease handed out was revoked")
		}
		return
	}
	if kept {
		t.Fatalf("the mint was refused (%v) but pool/a was kept", m.err)
	}
	if got := e.svc.Tokens.Leases("backend"); len(got) != 0 {
		t.Fatalf("%d leases on the removed revision", len(got))
	}
}

// TestRenewSurvivesNewRevision: a lease of an old revision renews after a
// new revision replaced it in the desired set.
func TestRenewSurvivesNewRevision(t *testing.T) {
	e, _ := leasedEnv(t)
	lease := e.svc.Tokens.Leases("backend")[0].Lease
	res, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/r000002": exampleScope("example-token")})
	if err != nil || !slices.Equal(res.Retained, []string{"pool/a"}) {
		t.Fatalf("apply: %+v, %v; want pool/a retained", res, err)
	}
	e.clock.Add(30 * time.Minute)
	exp, err := e.svc.Renew(as("backend"), lease)
	if err != nil || !exp.Equal(e.clock.Now().Add(time.Hour)) {
		t.Fatalf("renew of the old revision: %v, %v", exp, err)
	}
}
