// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/sign"
	"github.com/dantoac/credenza/internal/store"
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
		"SecretSet":     e.svc.SecretSet(p, "new-token", "canary-3", bind, false),
		"SecretRemove":  e.svc.SecretRemove(p, "other-token"),
		"ScopePut":      e.svc.ScopePut(p, "x", exampleScope("example-token")),
		"ScopeRemove":   e.svc.ScopeRemove(p, "shared"),
		"AddDomain":     e.svc.AddDomain(p, "example.com"),
	}
	for name, err := range checks {
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s by backend: %v, want ErrForbidden", name, err)
		}
	}
	if e.svc.ClientList(p) != nil || e.svc.SecretList(p) != nil || e.svc.ScopeList(p) != nil {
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
	if err := e.svc.SecretSet(OwnerPrincipal, "example-token", "canary-3", bind, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("existing secret without replace: %v, want ErrConflict", err)
	}
	if err := e.svc.SecretSet(OwnerPrincipal, "new-token", "bad\nvalue", bind, false); !errors.Is(err, ErrUsage) {
		t.Fatalf("value with a newline: %v, want ErrUsage", err)
	}
	if err := e.svc.SecretSet(OwnerPrincipal, "new-token", "canary-3", policy.Binding{Header: "Cookie"}, false); !errors.Is(err, ErrUsage) {
		t.Fatalf("bad header: %v, want ErrUsage", err)
	}
	if err := e.svc.SecretSet(OwnerPrincipal, "new-token", "canary-3", bind, false); err != nil {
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
	if err := e.svc.ScopePut(OwnerPrincipal, "pool/x", exampleScope("other-token")); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.ScopeList(OwnerPrincipal)["pool/x"]; !ok {
		t.Fatal("pool/x not listed")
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

func TestAddDomain(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.AddDomain(OwnerPrincipal, "example.com"); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.CA.(*fakeCA).domains; !slices.Equal(got, []string{"example.com"}) {
		t.Fatalf("CA domains %v", got)
	}
	if ev := e.lastEvent(t, "ca"); ev.Actor != "owner" || ev.Host != "example.com" {
		t.Fatalf("audit %+v", ev)
	}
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

func TestScopePutReplaceRevokes(t *testing.T) {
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
	if err := e.svc.ScopePut(OwnerPrincipal, "laptop-dev", narrower); err != nil {
		t.Fatal(err)
	}
	checkRevoked(t, e, tok, "scope", "revoked=1")
}

func TestScopeRemoveRevokes(t *testing.T) {
	e := newEnv(t)
	tok := selfLease(t, e)
	if err := e.svc.ScopeRemove(OwnerPrincipal, "laptop-dev"); err != nil {
		t.Fatal(err)
	}
	checkRevoked(t, e, tok, "scope", "revoked=1")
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
	if err := e.svc.SecretSet(OwnerPrincipal, "example-token", "canary-3", b, true); err != nil {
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
