// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
)

var bind = policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"}

func TestOwnerOnlyVerbs(t *testing.T) {
	e := newEnv(t)
	p := as("backend")
	checks := map[string]error{
		"ClientApprove": e.svc.ClientApprove(p, "laptop-2", "AAAA-AAAA-AAAA-AAAA", client.Spec{}),
		"ClientSet":     e.svc.ClientSet(p, "laptop", client.Spec{}),
		"ClientRemove":  e.svc.ClientRemove(p, "laptop"),
		"ClientRekey":   e.svc.ClientRekey(p, "laptop", "AAAA-AAAA-AAAA-AAAA"),
		"SecretSet":     e.svc.SecretSet(p, "new-token", static("canary-3", bind), false),
		"SecretRemove":  e.svc.SecretRemove(p, "other-token"),
		"ScopePut":      e.svc.ScopePut(p, "x", exampleScope("example-token")),
		"ScopeRemove":   e.svc.ScopeRemove(p, "shared"),
		"AddDomain":     e.svc.AddDomain(p, "example.com"),
		"ProfilePut":    e.svc.ProfilePut(p, "example-profile", exampleProfile(), false),
		"ProfileRemove": e.svc.ProfileRemove(p, "example-profile"),
	}
	for name, err := range checks {
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s by backend: %v, want ErrForbidden", name, err)
		}
	}
	if e.svc.ClientList(p) != nil || e.svc.SecretList(p) != nil || e.svc.ScopeList(p) != nil ||
		e.svc.ProfileList(p) != nil || e.svc.SecretStatus(p) != nil {
		t.Error("owner lists answered a non-owner")
	}
	if _, ok := e.svc.State.View().Clients["laptop"]; !ok {
		t.Error("laptop removed by a non-owner")
	}
}

func TestClientApprove(t *testing.T) {
	e := newEnv(t)
	pub := newKey(t)
	fp, err := e.svc.Enroll(pub, netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if fp != sign.Fingerprint(pub) {
		t.Fatalf("Enroll returned %s, want %s", fp, sign.Fingerprint(pub))
	}
	if _, name, ok := e.svc.KeyFor(fp); !ok || name != "" {
		t.Fatalf("KeyFor pending: %q %v, want pending", name, ok)
	}
	bad := map[string]client.Spec{
		"unknown scope":     {Perms: []client.Perm{client.Mint}, Mint: []string{"nope"}},
		"unknown default":   {Perms: []client.Perm{client.Mint}, Mint: []string{"laptop-dev"}, DefaultScope: "shared"},
		"unknown accept":    {Perms: []client.Perm{client.Proxy}, Accept: []string{"nobody"}},
		"unknown secret":    {Perms: []client.Perm{client.Scopes}, ScopeSecrets: []string{"nope"}},
		"prefix needs perm": {Perms: []client.Perm{client.Mint}, HostPrefix: "pool-"},
	}
	for name, s := range bad {
		if err := e.svc.ClientApprove(OwnerPrincipal, "laptop-2", fp, s); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: %v, want ErrUsage", name, err)
		}
	}
	if err := e.svc.ClientApprove(OwnerPrincipal, "owner", fp, client.Spec{}); !errors.Is(err, ErrUsage) {
		t.Errorf("reserved name: %v, want ErrUsage", err)
	}
	if err := e.svc.ClientApprove(OwnerPrincipal, "laptop-2", "AAAA-AAAA-AAAA-AAAA", client.Spec{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown fingerprint: %v, want ErrNotFound", err)
	}
	if err := e.svc.ClientApprove(OwnerPrincipal, "laptop", fp, client.Spec{}); !errors.Is(err, ErrConflict) {
		t.Errorf("existing name: %v, want ErrConflict", err)
	}
	spec := client.Spec{Perms: []client.Perm{client.Mint, client.Proxy}, Mint: []string{"laptop-dev"}, DefaultScope: "laptop-dev"}
	if err := e.svc.ClientApprove(OwnerPrincipal, "laptop-2", fp, spec); err != nil {
		t.Fatal(err)
	}
	c := e.svc.State.View().Clients["laptop-2"]
	if c.Key != keyString(pub) || c.ProxySecret == "" || c.CreatedBy != "owner" {
		t.Fatalf("laptop-2 %+v", c)
	}
	if _, name, ok := e.svc.KeyFor(fp); !ok || name != "laptop-2" {
		t.Fatalf("KeyFor approved: %q %v", name, ok)
	}
	if len(e.svc.Pending()) != 0 {
		t.Fatal("approved key still pending")
	}
	if got := e.svc.ClientList(OwnerPrincipal)["laptop-2"]; got.ProxySecret != "" || got.Key == "" {
		t.Fatalf("ClientList %+v, want the proxy secret emptied", got)
	}
	ev := e.lastEvent(t, "client")
	if ev.Actor != "owner" || ev.Client != "laptop-2" || !strings.Contains(ev.Diff, "laptop-2") {
		t.Fatalf("audit %+v", ev)
	}
}

func TestClientRemoveRevokesAndCloses(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientRemove(OwnerPrincipal, "laptop"); err != nil {
		t.Fatal(err)
	}
	v := e.svc.State.View()
	if _, ok := v.Clients["laptop"]; ok {
		t.Fatal("laptop still stored")
	}
	if got := v.Clients["worker-1"].Accept; slices.Contains(got, "laptop") {
		t.Fatalf("worker-1 still accepts laptop: %v", got)
	}
	if !slices.Contains(e.closer.names(), "laptop") {
		t.Fatalf("closed %v, want laptop", e.closer.names())
	}
	if got := e.svc.Tokens.Leases("laptop"); len(got) != 0 {
		t.Fatalf("laptop leases %+v, want none", got)
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); ok {
		t.Fatal("token of the removed client still live")
	}
	if ev := e.lastEvent(t, "client"); ev.Diff == "" || ev.Client != "laptop" {
		t.Fatalf("audit %+v", ev)
	}
	if err := e.svc.ClientRemove(OwnerPrincipal, "laptop"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second remove: %v, want ErrNotFound", err)
	}
}

func TestClientRekeyKeepsLeases(t *testing.T) {
	e := newEnv(t)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	old := e.svc.State.View().Clients["laptop"]
	pub := newKey(t)
	fp, err := e.svc.Enroll(pub, netip.MustParseAddr("192.0.2.11"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientRekey(OwnerPrincipal, "laptop", fp); err != nil {
		t.Fatal(err)
	}
	c := e.svc.State.View().Clients["laptop"]
	if c.Key != keyString(pub) || c.Key == old.Key {
		t.Fatal("key not changed")
	}
	if c.ProxySecret == old.ProxySecret || c.ProxySecret == "" {
		t.Fatal("proxy secret not changed")
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); !ok {
		t.Fatal("lease lost on rekey")
	}
	if !slices.Contains(e.closer.names(), "laptop") {
		t.Fatal("connections not closed on rekey")
	}
	if _, name, ok := e.svc.KeyFor(fp); !ok || name != "laptop" {
		t.Fatalf("KeyFor new key: %q %v", name, ok)
	}
}

func TestSecretVerbs(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.SecretSet(OwnerPrincipal, "example-token", static("canary-3", bind), false); !errors.Is(err, ErrConflict) {
		t.Fatalf("existing secret without replace: %v, want ErrConflict", err)
	}
	if err := e.svc.SecretSet(OwnerPrincipal, "new-token", static("bad\nvalue", bind), false); !errors.Is(err, ErrUsage) {
		t.Fatalf("value with a newline: %v, want ErrUsage", err)
	}
	if err := e.svc.SecretSet(OwnerPrincipal, "new-token", static("canary-3", policy.Binding{Header: "Cookie"}), false); !errors.Is(err, ErrUsage) {
		t.Fatalf("bad header: %v, want ErrUsage", err)
	}
	if err := e.svc.SecretSet(OwnerPrincipal, "new-token", static("canary-3", bind), false); err != nil {
		t.Fatal(err)
	}
	ev := e.lastEvent(t, "secret")
	if ev.Reason != "add" || strings.Contains(ev.Diff, "canary-3") {
		t.Fatalf("audit %+v, want add without the value", ev)
	}
	if err := e.svc.SecretRemove(OwnerPrincipal, "example-token"); !errors.Is(err, ErrConflict) {
		t.Fatalf("remove of a secret a scope uses: %v, want ErrConflict", err)
	}
	if err := e.svc.SecretRemove(OwnerPrincipal, "new-token"); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.SecretList(OwnerPrincipal); len(got) != 2 {
		t.Fatalf("SecretList %+v", got)
	}
}

func TestScopeVerbs(t *testing.T) {
	e := newEnv(t)
	s := exampleScope("example-token")
	s.Grants[0].Allow[0].Host = "example.com"
	if err := e.svc.ScopePut(OwnerPrincipal, "wide", s); !errors.Is(err, ErrUsage) {
		t.Fatalf("scope wider than the binding: %v, want ErrUsage", err)
	}
	if err := e.svc.ScopePut(OwnerPrincipal, "owner/x", exampleScope("other-token")); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.ScopeList(OwnerPrincipal)["owner/x"]; !ok {
		t.Fatal("owner/x not listed")
	}
	if err := e.svc.ScopeRemove(OwnerPrincipal, "laptop-dev"); err != nil {
		t.Fatal(err)
	}
	if c := e.svc.State.View().Clients["laptop"]; len(c.Mint) != 0 || c.DefaultScope != "" {
		t.Fatalf("laptop still names the removed scope: %+v", c)
	}
	if err := e.svc.ScopeRemove(OwnerPrincipal, "laptop-dev"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second remove: %v, want ErrNotFound", err)
	}
}

func newCAEnv(t *testing.T, domains ...string) (*env, *ca.Live, string) {
	t.Helper()
	e := newEnvWith(t, func(d *store.Data) {
		certPEM, keyPEM, err := ca.New(ca.DefaultName, domains, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		d.CA = &store.CA{CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
	})
	initial := e.svc.State.View().CA
	root, err := ca.Load([]byte(initial.CertPEM), []byte(initial.KeyPEM), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	live := ca.NewLive(root)
	e.svc.CA = live
	return e, live, filepath.Join(filepath.Dir(e.auditPath), "store.enc")
}

func checkStoredCA(t *testing.T, e *env, path, certPEM, keyPEM string) {
	t.Helper()
	disk, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	want := store.CA{CertPEM: certPEM, KeyPEM: keyPEM}
	if disk.CA == nil || *disk.CA != want {
		t.Error("stored CA differs from the expected certificate and key")
	}
	if view := e.svc.State.View(); view.CA == nil || *view.CA != want {
		t.Error("published store view differs from the expected certificate and key")
	}
}

func TestAddDomain(t *testing.T) {
	e, live, path := newCAEnv(t, "example.com")
	initial := e.svc.State.View().CA
	if err := e.svc.AddDomain(OwnerPrincipal, "example.org"); err != nil {
		t.Fatal(err)
	}
	if got := live.Get().Domains(); !slices.Equal(got, []string{"example.com", "example.org"}) {
		t.Fatalf("CA domains %v", got)
	}
	checkStoredCA(t, e, path, string(live.CertPEM()), initial.KeyPEM)
	if ev := e.lastEvent(t, "ca"); ev.Actor != "owner" || ev.Host != "example.org" || ev.Decision != "allow" || ev.Diff != "~ ca" {
		t.Fatalf("audit %+v", ev)
	}
}

func TestAddDomainRejectsInvalidHost(t *testing.T) {
	e, live, path := newCAEnv(t, "example.com")
	before := live.Get()
	initial := e.svc.State.View()
	domains := []string{"*.example.org", "example.org.", "example.org:443", ""}
	for _, domain := range domains {
		if err := e.svc.AddDomain(OwnerPrincipal, domain); !errors.Is(err, ErrUsage) {
			t.Errorf("AddDomain(%q) error = %v, want ErrUsage", domain, err)
		}
	}
	if live.Get() != before || e.svc.State.View() != initial {
		t.Error("invalid domain changed the live CA or store view")
	}
	checkStoredCA(t, e, path, initial.CA.CertPEM, initial.CA.KeyPEM)
	events := e.events(t)
	if len(events) != len(domains) {
		t.Fatalf("got %d audit events, want %d", len(events), len(domains))
	}
	for _, ev := range events {
		if ev.Event != "ca" || ev.Actor != "owner" || ev.Host != "" ||
			ev.Decision != "deny" || ev.Reason != "invalid-domain" || ev.Diff != "" {
			t.Errorf("audit %+v, want a deny without the invalid value or a diff", ev)
		}
	}
}

func TestAddDomainRejectsUnconstrainedCA(t *testing.T) {
	e, live, path := newCAEnv(t)
	before := live.Get()
	initial := e.svc.State.View()
	err := e.svc.AddDomain(OwnerPrincipal, "example.org")
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "CA has no name constraints; nothing to add") {
		t.Fatalf("AddDomain error = %v, want ErrConflict with the CA refusal", err)
	}
	if live.Get() != before || e.svc.State.View() != initial {
		t.Error("refusal changed the live CA or store view")
	}
	checkStoredCA(t, e, path, initial.CA.CertPEM, initial.CA.KeyPEM)
	events := e.events(t)
	if len(events) != 1 || events[0].Event != "ca" || events[0].Actor != "owner" ||
		events[0].Host != "example.org" || events[0].Decision != "deny" ||
		events[0].Reason != "unconstrained" || events[0].Diff != "" {
		t.Fatalf("audit %+v, want one deny for the unconstrained CA", events)
	}
}

func TestAddDomainSaveFails(t *testing.T) {
	e, live, path := newCAEnv(t, "example.com")
	initial := e.svc.State.View()
	old := live.Get()
	unlock, err := store.Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := e.svc.AddDomain(OwnerPrincipal, "example.org"); err == nil {
		t.Fatal("AddDomain succeeded with a locked store")
	}
	if e.svc.State.View() != initial || live.Get() != old {
		t.Error("failed save published a new store or CA")
	}
	checkStoredCA(t, e, path, initial.CA.CertPEM, initial.CA.KeyPEM)
	if len(e.events(t)) != 0 {
		t.Error("failed save wrote an audit event")
	}
}

func TestAddDomainRejectsStoreCAReplacement(t *testing.T) {
	e, live, path := newCAEnv(t, "example.com")
	before := live.Get()
	certPEM, keyPEM, err := ca.New(ca.DefaultName, []string{"example.com"}, e.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	disk := e.svc.State.View().Clone()
	disk.CA = &store.CA{CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
	if err := store.Save(path, disk, testPass); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.AddDomain(OwnerPrincipal, "example.org"); !errors.Is(err, ErrConflict) {
		t.Fatalf("AddDomain error = %v, want ErrConflict", err)
	}
	after, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if after.CA == nil || *after.CA != *disk.CA || live.Get() != before || len(e.events(t)) != 0 {
		t.Error("conflicting reissue changed the on-disk CA, live CA, or audit log")
	}
}

func TestAddDomainBackupFails(t *testing.T) {
	e, live, path := newCAEnv(t, "example.com")
	initial := e.svc.State.View()
	backupPath := filepath.Join(filepath.Dir(path), "backup")
	if err := os.WriteFile(backupPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.AddDomain(OwnerPrincipal, "example.org"); !errors.Is(err, state.ErrBackup) {
		t.Fatalf("AddDomain error = %v, want ErrBackup", err)
	}
	if err := live.CheckHost("api.example.org"); err != nil {
		t.Fatal(err)
	}
	checkStoredCA(t, e, path, string(live.CertPEM()), initial.CA.KeyPEM)
	if ev := e.lastEvent(t, "ca"); ev.Diff != "~ ca" {
		t.Fatalf("audit %+v", ev)
	}
}

func TestAddDomainDirSyncFails(t *testing.T) {
	e, live, path := newCAEnv(t, "example.com")
	initial := e.svc.State.View()
	restore := unsyncable(t, e)
	err := e.svc.AddDomain(OwnerPrincipal, "example.org")
	restore()
	if !errors.Is(err, store.ErrNotSynced) {
		t.Fatalf("AddDomain error = %v, want ErrNotSynced", err)
	}
	if err := live.CheckHost("api.example.org"); err != nil {
		t.Fatal(err)
	}
	checkStoredCA(t, e, path, string(live.CertPEM()), initial.CA.KeyPEM)
}

func TestAddDomainAuditFails(t *testing.T) {
	e, live, path := newCAEnv(t, "example.com")
	initial := e.svc.State.View()
	if err := e.svc.Audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.AddDomain(OwnerPrincipal, "example.org"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("AddDomain error = %v, want closed audit log", err)
	}
	if err := live.CheckHost("api.example.org"); err != nil {
		t.Fatal(err)
	}
	checkStoredCA(t, e, path, string(live.CertPEM()), initial.CA.KeyPEM)
}

// selfLease mints a Self lease of laptop on laptop-dev and returns its token.
func selfLease(t *testing.T, e *env) string {
	t.Helper()
	res, err := e.svc.Mint(as("laptop"), MintRequest{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Tokens[0].Token
}

func checkRevoked(t *testing.T, e *env, tok, event, reason string) {
	t.Helper()
	if _, ok := e.svc.Tokens.Lookup(tok); ok {
		t.Fatal("lease still live")
	}
	if ev := e.lastEvent(t, event); ev.Reason != reason {
		t.Fatalf("audit %+v, want reason %q", ev, reason)
	}
}

// TestScopePutLeasedRefused: a scope with a live lease is a revision in
// use, managed or not. The owner cannot change it (a "leased" conflict
// that keeps the lease) until its leases end; the same content is no
// change and passes.
func TestScopePutLeasedRefused(t *testing.T) {
	e := newEnv(t)
	tok := selfLease(t, e)
	// The same content changes nothing.
	if err := e.svc.ScopePut(OwnerPrincipal, "laptop-dev", exampleScope("example-token")); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("an unchanged ScopePut revoked the lease")
	}
	narrower := exampleScope("example-token")
	narrower.Grants[0].Allow[0].Methods = []string{"HEAD"}
	err := e.svc.ScopePut(OwnerPrincipal, "laptop-dev", narrower)
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "live leases") {
		t.Fatalf("ScopePut on a leased scope: %v, want a live leases conflict", err)
	}
	if ev := e.lastEvent(t, "scope"); ev.Decision != "deny" || ev.Reason != "leased" {
		t.Fatalf("audit %+v, want deny reason leased", ev)
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("the refused ScopePut revoked the lease")
	}
	if store.ScopeHash(e.svc.State.View().Scopes["laptop-dev"]) != store.ScopeHash(exampleScope("example-token")) {
		t.Fatal("the leased scope changed")
	}
	// Once its leases end the owner may change it.
	e.clock.Add(DefaultMaxSelf)
	e.svc.Tokens.Prune()
	if err := e.svc.ScopePut(OwnerPrincipal, "laptop-dev", narrower); err != nil {
		t.Fatal(err)
	}
	checkRevoked(t, e, tok, "scope", "revoked=0")
}

func TestScopeRemoveLeasedRefused(t *testing.T) {
	e := newEnv(t)
	tok := selfLease(t, e)
	if err := e.svc.ScopeRemove(OwnerPrincipal, "laptop-dev"); !errors.Is(err, ErrConflict) {
		t.Fatalf("ScopeRemove of a leased scope: %v, want ErrConflict", err)
	}
	if _, ok := e.svc.State.View().Scopes["laptop-dev"]; !ok {
		t.Fatal("the leased scope was removed")
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("the refused ScopeRemove revoked the lease")
	}
	// Taking the scope from the client's Mint revokes its leases; then
	// the scope goes.
	if err := e.svc.ClientSet(OwnerPrincipal, "laptop", client.Spec{
		Perms: []client.Perm{client.Mint, client.Proxy}, Mint: []string{},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ScopeRemove(OwnerPrincipal, "laptop-dev"); err != nil {
		t.Fatal(err)
	}
	checkRevoked(t, e, tok, "scope", "revoked=0")
}

func TestClientSetMintRemovalRevokes(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		l := d.Clients["laptop"]
		l.Mint = []string{"laptop-dev", "shared"}
		d.Clients["laptop"] = l
	})
	tok := selfLease(t, e)
	shared, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "shared"})
	if err != nil {
		t.Fatal(err)
	}
	spec := client.Spec{Perms: []client.Perm{client.Mint, client.Proxy}, Mint: []string{"shared"}}
	if err := e.svc.ClientSet(OwnerPrincipal, "laptop", spec); err != nil {
		t.Fatal(err)
	}
	checkRevoked(t, e, tok, "client", "revoked=1")
	if _, ok := e.svc.Tokens.Lookup(shared.Tokens[0].Token); !ok {
		t.Fatal("lease of a scope laptop keeps was revoked")
	}
}

func TestSecretReplaceRevokes(t *testing.T) {
	e := newEnv(t)
	tok := selfLease(t, e)
	b := bind
	b.DenyPaths = []string{"/admin/"}
	if err := e.svc.SecretSet(OwnerPrincipal, "example-token", static("canary-3", b), true); err != nil {
		t.Fatal(err)
	}
	checkRevoked(t, e, tok, "secret", "replace revoked=1")
}

func TestSecretRemoveRevokes(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		l := d.Clients["laptop"]
		l.Mint = []string{"laptop-dev", "shared"}
		d.Clients["laptop"] = l
	})
	res, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "shared"})
	if err != nil {
		t.Fatal(err)
	}
	// Dropped behind the service, so only SecretRemove ends the lease.
	if _, err := e.svc.State.Apply(func(d *store.Data) error {
		delete(d.Scopes, "shared")
		l := d.Clients["laptop"]
		l.Mint = []string{"laptop-dev"}
		d.Clients["laptop"] = l
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SecretRemove(OwnerPrincipal, "other-token"); err != nil {
		t.Fatal(err)
	}
	checkRevoked(t, e, res.Tokens[0].Token, "secret", "rm revoked=1")
}

func TestSecretSetRefresh(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.SecretSet(OwnerPrincipal, "codex", codexInput(), false); err != nil {
		t.Fatal(err)
	}
	sec := e.svc.State.View().Secrets["codex"]
	if sec.Type != store.TypeRefresh || sec.Profile != "chatgpt-codex" || sec.Meta["account_id"] != "acct-example" ||
		sec.RefreshToken != "EXAMPLE-REFRESH-1" || sec.Value != "" {
		t.Fatalf("stored secret: type %q profile %q meta %v", sec.Type, sec.Profile, sec.Meta)
	}
	var got SecretInfo
	for _, i := range e.svc.SecretList(OwnerPrincipal) {
		if i.Name == "codex" {
			got = i
		}
	}
	if got.Type != store.TypeRefresh || got.Profile != "chatgpt-codex" || got.Meta["account_id"] != "acct-example" {
		t.Fatalf("SecretList codex = %+v", got)
	}
	if strings.Contains(fmt.Sprintf("%+v", e.svc.SecretList(OwnerPrincipal)), "EXAMPLE-REFRESH-1") {
		t.Fatal("SecretList carries the refresh token")
	}
	if ev := e.lastEvent(t, "secret"); ev.Reason != "add" || strings.Contains(ev.Diff, "EXAMPLE-REFRESH-1") {
		t.Fatalf("audit %+v, want add without the refresh token", ev)
	}
	// The listed metadata is a copy.
	got.Meta["account_id"] = "changed"
	if e.svc.State.View().Secrets["codex"].Meta["account_id"] != "acct-example" {
		t.Fatal("SecretList shares the stored meta map")
	}
}

func TestSecretSetRefreshUnknownProfile(t *testing.T) {
	e := newEnv(t)
	in := codexInput()
	in.Profile = "no-such-profile"
	if err := e.svc.SecretSet(OwnerPrincipal, "codex", in, false); !errors.Is(err, ErrUsage) {
		t.Fatalf("unknown profile: %v, want ErrUsage", err)
	}
}

func TestSecretSetRefreshMissingMeta(t *testing.T) {
	e := newEnv(t)
	in := codexInput()
	in.Meta = nil
	err := e.svc.SecretSet(OwnerPrincipal, "codex", in, false)
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), `meta "account_id"`) {
		t.Fatalf("missing account_id: %v, want ErrUsage naming meta \"account_id\"", err)
	}
	// Other malformed inputs are usage errors too, never a stored secret.
	bad := map[string]func(*SecretInput){
		"refresh with a value":      func(in *SecretInput) { in.Value = "canary-3" },
		"refresh without a token":   func(in *SecretInput) { in.RefreshToken = "" },
		"refresh token with a LF":   func(in *SecretInput) { in.RefreshToken = "EXAMPLE\nREFRESH" },
		"refresh in X-Api-Key":      func(in *SecretInput) { in.Binding.Header = "X-Api-Key" },
		"unknown type":              func(in *SecretInput) { in.Type = "oauth" },
		"static with a profile":     func(in *SecretInput) { *in = static("canary-3", codexBind); in.Profile = "chatgpt-codex" },
		"static with refresh token": func(in *SecretInput) { *in = static("canary-3", codexBind); in.RefreshToken = "EXAMPLE-REFRESH-1" },
		"bad meta key":              func(in *SecretInput) { in.Meta = map[string]string{"account_id": "acct-example", "Bad-Key": "x"} },
	}
	for name, edit := range bad {
		in := codexInput()
		edit(&in)
		if err := e.svc.SecretSet(OwnerPrincipal, "codex", in, false); !errors.Is(err, ErrUsage) {
			t.Errorf("%s: %v, want ErrUsage", name, err)
		}
	}
	if _, ok := e.svc.State.View().Secrets["codex"]; ok {
		t.Fatal("a refused input was stored")
	}
}

func TestSecretSetUncoveredHost(t *testing.T) {
	e := newEnv(t)
	e.cover("example.com", "openai.com")
	err := e.svc.SecretSet(OwnerPrincipal, "codex", codexInput(), false)
	var unc *UncoveredError
	if !errors.As(err, &unc) || unc.Host != "chatgpt.com" || !errors.Is(err, ErrUsage) {
		t.Fatalf("uncovered host: %v, want *UncoveredError for chatgpt.com wrapping ErrUsage", err)
	}
	if want := "host chatgpt.com is not covered by the CA; run: credenza ca add-domain chatgpt.com"; err.Error() != want {
		t.Fatalf("error text %q, want %q", err, want)
	}
	if _, ok := e.svc.State.View().Secrets["codex"]; ok {
		t.Fatal("secret stored although its host is not covered")
	}
	// A static secret is checked the same way.
	err = e.svc.SecretSet(OwnerPrincipal, "new-token", static("canary-3", codexBind), false)
	if !errors.As(err, &unc) || unc.Host != "chatgpt.com" {
		t.Fatalf("uncovered static host: %v, want *UncoveredError", err)
	}
	if d := e.svc.CA.(*fakeCA).domains; len(d) != 0 {
		t.Fatalf("SecretSet changed the CA: %v", d)
	}
}

func TestSecretSetRefreshUncoveredTokenHost(t *testing.T) {
	e := newEnv(t)
	e.cover("example.com", "chatgpt.com")
	err := e.svc.SecretSet(OwnerPrincipal, "codex", codexInput(), false)
	var unc *UncoveredError
	if !errors.As(err, &unc) || unc.Host != "auth.openai.com" ||
		!strings.Contains(err.Error(), "run: credenza ca add-domain auth.openai.com") {
		t.Fatalf("uncovered token host: %v, want *UncoveredError naming auth.openai.com", err)
	}
	if _, ok := e.svc.State.View().Secrets["codex"]; ok {
		t.Fatal("secret stored although its token host is not covered")
	}
}

func TestReplaceClearsNeedsLogin(t *testing.T) {
	e := newEnvWith(t, withCodex)
	e.refresher.set("codex", refresh.Status{State: "needs-login", LastError: "invalid_grant"})
	res, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "laptop-dev"})
	if err != nil {
		t.Fatal(err)
	}
	codexLease := issueCodexLease(t, e)
	in := codexInput()
	in.RefreshToken = "EXAMPLE-REFRESH-2"
	if err := e.svc.SecretSet(OwnerPrincipal, "codex", in, true); err != nil {
		t.Fatal(err)
	}
	if got := e.refresher.forgotten(); !slices.Equal(got, []string{"codex"}) {
		t.Fatalf("Forget calls %v, want [codex]", got)
	}
	if _, ok := e.svc.Tokens.Lookup(codexLease); ok {
		t.Fatal("lease holding the replaced secret is still live")
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); !ok {
		t.Fatal("lease of another secret was revoked")
	}
	// The codex-dev lease held two tokens, CODEX_TOKEN and EXAMPLE_TOKEN.
	if ev := e.lastEvent(t, "secret"); ev.Reason != "replace revoked=2" {
		t.Fatalf("audit %+v, want replace revoked=2", ev)
	}
}

// issueCodexLease mints a lease of laptop on codex-dev, with the Refresher
// answering ok for the time of the mint, and returns the CODEX_TOKEN token.
func issueCodexLease(t *testing.T, e *env) string {
	t.Helper()
	old, had := e.refresher.Status("codex")
	e.refresher.set("codex", refresh.Status{State: "ok"})
	res, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "codex-dev"})
	if had {
		e.refresher.set("codex", old)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range res.Tokens {
		if tok.Env == "CODEX_TOKEN" {
			return tok.Token
		}
	}
	t.Fatalf("no CODEX_TOKEN in %+v", res.Tokens)
	return ""
}

func TestSecretRemoveForgets(t *testing.T) {
	e := newEnvWith(t, withCodex)
	tok := issueCodexLease(t, e)
	// A scope with a live lease cannot go: the lease ends first.
	sc, ok := e.svc.Tokens.Lookup(tok)
	if !ok {
		t.Fatal("no live codex lease")
	}
	if err := e.svc.Revoke(as(sc.Owner), sc.Lease); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ScopeRemove(OwnerPrincipal, "codex-dev"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SecretRemove(OwnerPrincipal, "codex"); err != nil {
		t.Fatal(err)
	}
	if got := e.refresher.forgotten(); !slices.Equal(got, []string{"codex"}) {
		t.Fatalf("Forget calls %v, want [codex]", got)
	}
	// A refused remove forgets nothing.
	if err := e.svc.SecretRemove(OwnerPrincipal, "codex"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second remove: %v, want ErrNotFound", err)
	}
	if got := e.refresher.forgotten(); len(got) != 1 {
		t.Fatalf("Forget calls %v after a refused remove", got)
	}
}

// A nil Refresher is no state: replace and remove still work.
func TestNilRefresher(t *testing.T) {
	e := newEnvWith(t, withCodex)
	e.svc.Refresh = nil
	if err := e.svc.SecretSet(OwnerPrincipal, "codex", codexInput(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "codex-dev"}); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.SecretStatus(OwnerPrincipal); len(got) != 1 || got[0].State != "idle" {
		t.Fatalf("SecretStatus with no Refresher = %+v, want codex idle", got)
	}
}

// applySoon runs fn through State.Apply and fails t when the store lock
// is not free within 15 seconds, instead of hanging when the caller holds
// it.
func applySoon(t *testing.T, e *env, fn func(*store.Data) error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.State.Apply(fn)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Apply: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Error("CheckHost ran under the store lock")
	}
}

// The CA is asked before the store lock is taken: a change inside
// CheckHost goes through at once instead of waiting for SecretSet.
func TestSecretSetChecksCANotUnderStoreLock(t *testing.T) {
	e := newEnv(t)
	e.svc.CA.(*fakeCA).onCheck = func() {
		applySoon(t, e, func(*store.Data) error { return nil })
	}
	if err := e.svc.SecretSet(OwnerPrincipal, "new-token", static("canary-3", bind), false); err != nil {
		t.Fatal(err)
	}
}

// A profile changed between the coverage check and the save is
// ErrConflict, and nothing is stored.
func TestSecretSetProfileChangedDuringCheck(t *testing.T) {
	e := newEnvWith(t, withExampleProfile)
	e.svc.CA.(*fakeCA).onCheck = func() {
		applySoon(t, e, func(d *store.Data) error {
			pr := d.Profiles["example-profile"]
			pr.MarginText = "2m"
			d.Profiles["example-profile"] = pr
			return nil
		})
	}
	in := codexInput()
	in.Profile, in.Binding = "example-profile", bind
	if err := e.svc.SecretSet(OwnerPrincipal, "new-secret", in, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("profile changed during the check: %v, want ErrConflict", err)
	}
	if _, ok := e.svc.State.View().Secrets["new-secret"]; ok {
		t.Fatal("secret stored against a changed profile")
	}
}

// A CA failure that is not about coverage keeps its cause and gives no
// add-domain hint.
func TestSecretSetCAFailureNotUncovered(t *testing.T) {
	e := newEnv(t)
	e.svc.CA.(*fakeCA).fail = errors.New("generate leaf key: entropy source failed")
	err := e.svc.SecretSet(OwnerPrincipal, "new-token", static("canary-3", bind), false)
	var unc *UncoveredError
	if err == nil || errors.As(err, &unc) || errors.Is(err, ErrUsage) || strings.Contains(err.Error(), "add-domain") ||
		!strings.Contains(err.Error(), "entropy source failed") {
		t.Fatalf("CA failure: %v, want an internal error with its cause and no add-domain hint", err)
	}
	if _, ok := e.svc.State.View().Secrets["new-token"]; ok {
		t.Fatal("secret stored although the CA check failed")
	}
}
