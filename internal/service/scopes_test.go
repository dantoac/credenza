// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"slices"
	"testing"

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
