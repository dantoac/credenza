// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"slices"
	"testing"

	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/store"
)

func TestSetScopesOutsidePrefix(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"other/x": exampleScope("example-token")})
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
	_, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"pool/a": exampleScope("other-token")})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("secret outside ScopeSecrets: %v, want ErrForbidden", err)
	}
	if ev := e.lastEvent(t, "scope"); ev.Decision != "deny" || ev.Reason != "secret" || ev.Actor != "backend" {
		t.Fatalf("audit %+v, want deny reason secret by backend", ev)
	}
}

func TestSetScopesNeedsPerm(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.SetScopes(as("laptop"), map[string]policy.Scope{"pool/a": exampleScope("example-token")})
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
	if _, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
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
	if _, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"pool/b": exampleScope("example-token"), "pool/a": exampleScope("example-token")}); err != nil {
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
	_, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"pool/a": s})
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
	diff, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")})
	if err != nil {
		t.Fatal(err)
	}
	if len(diff) == 0 {
		t.Fatal("SetScopes returned no diff")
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

func TestSetScopesRevokesChangedAndRemoved(t *testing.T) {
	e := proxyBackend(t)
	leaseOf := map[string]string{}
	for _, sc := range []string{"pool/a", "pool/b", "laptop-dev"} {
		// Self leases: they are never renewed, so only a revoke ends them.
		res, err := e.svc.Mint(as("backend"), MintRequest{Scope: sc})
		if err != nil {
			t.Fatal(err)
		}
		leaseOf[sc] = res.Tokens[0].Token
	}
	changed := exampleScope("example-token")
	changed.Grants[0].Allow[0].Paths = []string{"/v1/"}
	// pool/a changes, pool/b goes away.
	if _, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"pool/a": changed}); err != nil {
		t.Fatal(err)
	}
	for sc, live := range map[string]bool{"pool/a": false, "pool/b": false, "laptop-dev": true} {
		if _, ok := e.svc.Tokens.Lookup(leaseOf[sc]); ok != live {
			t.Errorf("lease of %s live=%v, want %v", sc, ok, live)
		}
	}
	if ev := e.lastEvent(t, "scope"); ev.Reason != "revoked=2" {
		t.Fatalf("audit %+v, want reason revoked=2", ev)
	}
}

func TestSetScopesKeepsUnchanged(t *testing.T) {
	e := proxyBackend(t)
	res, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a"})
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]policy.Scope{"pool/a": exampleScope("example-token"), "pool/b": exampleScope("example-token")}
	if _, err := e.svc.SetScopes(as("backend"), set); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); !ok {
		t.Fatal("an unchanged scope revoked its lease")
	}
	if ev := e.lastEvent(t, "scope"); ev.Reason != "revoked=0" {
		t.Fatalf("audit %+v, want reason revoked=0", ev)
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
	if _, err := e.svc.SetScopes(as("backend"), map[string]policy.Scope{"pool/a": s}); !errors.Is(err, ErrUsage) {
		t.Fatalf("rule to auth.openai.com for a secret bound to chatgpt.com: %v, want ErrUsage", err)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; ok {
		t.Fatal("scope stored")
	}
}
