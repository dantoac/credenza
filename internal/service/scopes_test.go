// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"slices"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

func TestSetScopesOutsidePrefix(t *testing.T) {
	e := newEnv(t)
	_, err := setScopes(e, as("backend"), map[string]policy.Scope{"other/x": exampleScope("example-token")})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("scope outside the prefix: %v, want ErrForbidden", err)
	}
	if _, ok := e.svc.State.View().Scopes["other/x"]; ok {
		t.Fatal("scope outside the prefix was stored")
	}
	if ev := e.lastEvent(t, "scope"); ev.Decision != "deny" || ev.Actor != "backend" {
		t.Fatalf("audit %+v, want deny by backend", ev)
	}
}

func TestSetScopesUnassignedSecret(t *testing.T) {
	e := newEnv(t)
	_, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("other-token")})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("secret outside ScopeSecrets: %v, want ErrForbidden", err)
	}
	if ev := e.lastEvent(t, "scope"); ev.Decision != "deny" || ev.Reason != "secret" || ev.Actor != "backend" {
		t.Fatalf("audit %+v, want deny reason secret by backend", ev)
	}
}

func TestSetScopesNeedsPerm(t *testing.T) {
	e := newEnv(t)
	_, err := setScopes(e, as("laptop"), map[string]policy.Scope{"pool/a": exampleScope("example-token")})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("SetScopes without the scopes permission: %v, want ErrForbidden", err)
	}
}

func TestSetScopesDeletesExtras(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		d.Scopes["pool/a"] = exampleScope("example-token")
		d.Scopes["pool/b"] = exampleScope("example-token")
		b := d.Clients["backend"]
		b.Mint = []string{"laptop-dev", "pool/a", "pool/b"}
		d.Clients["backend"] = b
	})
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	v := e.svc.State.View()
	if _, ok := v.Scopes["pool/b"]; ok {
		t.Fatal("pool/b still stored")
	}
	if _, ok := v.Scopes["pool/a"]; !ok {
		t.Fatal("pool/a gone")
	}
	if got := v.Clients["backend"].Mint; !slices.Equal(got, []string{"laptop-dev", "pool/a"}) {
		t.Fatalf("backend Mint %v, want [laptop-dev pool/a]", got)
	}
}

func TestSetScopesAddsToMint(t *testing.T) {
	e := newEnv(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/b": exampleScope("example-token"), "pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.State.View().Clients["backend"].Mint; !slices.Equal(got, []string{"laptop-dev", "pool/a", "pool/b"}) {
		t.Fatalf("backend Mint %v", got)
	}
	if _, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a", Presenters: []string{"laptop"}}); !errors.Is(err, ErrForbidden) {
		// laptop does not accept backend.
		t.Fatalf("Mint for laptop: %v, want ErrForbidden", err)
	}
}

func TestSetScopesCannotWidenBinding(t *testing.T) {
	e := newEnv(t)
	s := exampleScope("example-token")
	s.Grants[0].Allow[0].Host = "example.com"
	_, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": s})
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("rule outside the binding: %v, want ErrUsage", err)
	}
}

func TestSecretInfos(t *testing.T) {
	e := newEnv(t)
	got := e.svc.SecretInfos(as("backend"))
	if len(got) != 1 || got[0].Name != "example-token" || got[0].Header != "Authorization" || !slices.Equal(got[0].Hosts, []string{"api.example.com"}) {
		t.Fatalf("SecretInfos %+v", got)
	}
	if got := e.svc.SecretInfos(as("laptop")); len(got) != 0 {
		t.Fatalf("SecretInfos without scopes: %+v", got)
	}
}

func TestChangeAuditHasActorAndDiff(t *testing.T) {
	e := newEnv(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	ev := e.lastEvent(t, "scope")
	if ev.Actor != "backend" || ev.Diff == "" || ev.Decision != "allow" {
		t.Fatalf("audit %+v, want allow by backend with a diff", ev)
	}
}

// proxyBackend gives backend the proxy permission so it can hold a Self
// lease, and the scopes pool/a and pool/b.
func proxyBackend(t *testing.T) *env {
	return newEnvWith(t, func(d *store.Data) {
		d.Scopes["pool/a"] = exampleScope("example-token")
		d.Scopes["pool/b"] = exampleScope("example-token")
		b := d.Clients["backend"]
		b.Perms = append(b.Perms, client.Proxy)
		b.ProxySecret = proxySecret(t)
		b.Mint = []string{"laptop-dev", "pool/a", "pool/b"}
		d.Clients["backend"] = b
	})
}

func TestSetScopesKeepsUnchanged(t *testing.T) {
	e := proxyBackend(t)
	res, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a"})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]policy.Scope{"pool/a": exampleScope("example-token"), "pool/b": exampleScope("example-token")}
	if _, err := setScopes(e, as("backend"), set); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); !ok {
		t.Fatal("an unchanged scope revoked its lease")
	}
	if ev := e.lastEvent(t, "scope"); ev.Reason != "retained=0 revoked=0" {
		t.Fatalf("audit %+v, want reason retained=0 revoked=0", ev)
	}
}

func TestSetScopesRenewableCannotWiden(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		withCodex(d)
		b := d.Clients["backend"]
		b.ScopeSecrets = append(b.ScopeSecrets, "codex")
		d.Clients["backend"] = b
	})
	s := policy.Scope{Grants: []policy.Grant{{
		Env: "CODEX_TOKEN", Secret: "codex", TTLText: "1h",
		Allow: []policy.Rule{{Host: "auth.openai.com", Methods: []string{"POST"}, Paths: []string{"/oauth/token"}}},
	}}}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": s}); !errors.Is(err, ErrUsage) {
		t.Fatalf("rule to auth.openai.com for a secret bound to chatgpt.com: %v, want ErrUsage", err)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; ok {
		t.Fatal("scope stored")
	}
}

// TestBorrowedRevisionCannotBeDeletedWithLeases: laptop mints pool/a, a
// revision under backend's prefix the owner lent it. Neither backend's
// snapshot nor the owner can remove or change it while laptop's lease
// lives.
func TestBorrowedRevisionCannotBeDeletedWithLeases(t *testing.T) {
	e := newEnv(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientSet(OwnerPrincipal, "laptop", client.Spec{
		Perms: []client.Perm{client.Mint, client.Proxy}, Mint: []string{"laptop-dev", "pool/a"}, DefaultScope: "laptop-dev",
	}); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "pool/a", Presenters: []string{"worker-1"}})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := setScopes(e, as("backend"), map[string]policy.Scope{})
	if err != nil || !slices.Equal(snap.Retained, []string{"pool/a"}) {
		t.Fatalf("apply without pool/a: %+v, %v; want it retained", snap, err)
	}
	if err := e.svc.ScopeRemoveBreakGlass(OwnerPrincipal, "pool/a"); !errors.Is(err, ErrConflict) {
		t.Fatalf("break-glass remove of the borrowed revision: %v, want ErrConflict", err)
	}
	changed := exampleScope("example-token")
	changed.Grants[0].Allow[0].Paths = []string{"/v1/"}
	if err := e.svc.ScopePutBreakGlass(OwnerPrincipal, "pool/a", changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("break-glass change of the borrowed revision: %v, want ErrConflict", err)
	}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": changed}); !errors.Is(err, ErrConflict) {
		t.Fatalf("snapshot change of the borrowed revision: %v, want ErrConflict", err)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; !ok {
		t.Fatal("the borrowed revision was removed")
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); !ok {
		t.Fatal("laptop's lease was revoked")
	}
	// Once laptop's lease ends, the next apply drops the revision.
	if err := e.svc.Revoke(as("laptop"), res.Lease); err != nil {
		t.Fatal(err)
	}
	if snap, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil || len(snap.Retained) != 0 {
		t.Fatalf("apply after the lease ended: %+v, %v", snap, err)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; ok {
		t.Fatal("the revision outlived its last lease and a later apply")
	}
}
