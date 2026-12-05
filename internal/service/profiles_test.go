// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/store"
)

// exampleProfile is a stored profile with no agent refresh.
func exampleProfile() policy.Profile {
	return policy.Profile{
		TokenURL: "https://auth.example.com/oauth/token",
		ClientID: "example-client",
		Encoding: "form",
		Scheme:   "Bearer",
		Lifetime: []string{"expires_in"},
		Meta:     []string{"account_id"},
	}
}

// withExampleProfile stores example-profile and a renewable secret
// example-secret that uses it, in the scope example-dev of laptop.
func withExampleProfile(d *store.Data) {
	d.Profiles = map[string]policy.Profile{"example-profile": exampleProfile()}
	d.Secrets["example-secret"] = store.Secret{
		Type: store.TypeRefresh, RefreshToken: "EXAMPLE-REFRESH-1", Profile: "example-profile",
		Meta: map[string]string{"account_id": "acct-example"}, Binding: bind,
	}
	d.Scopes["example-dev"] = exampleScope("example-secret")
	l := d.Clients["laptop"]
	l.Mint = append(l.Mint, "example-dev")
	d.Clients["laptop"] = l
}

func TestProfilePutOwnerOnly(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.ProfilePut(as("backend"), "example-profile", exampleProfile(), false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("ProfilePut by backend: %v, want ErrForbidden", err)
	}
	if e.svc.ProfileList(as("backend")) != nil {
		t.Fatal("ProfileList answered a non-owner")
	}
	if err := e.svc.ProfilePut(OwnerPrincipal, "example-profile", exampleProfile(), false); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ProfilePut(OwnerPrincipal, "example-profile", exampleProfile(), false); !errors.Is(err, ErrConflict) {
		t.Fatalf("existing profile without replace: %v, want ErrConflict", err)
	}
	bad := exampleProfile()
	bad.Encoding = "xml"
	if err := e.svc.ProfilePut(OwnerPrincipal, "other-profile", bad, false); !errors.Is(err, ErrUsage) {
		t.Fatalf("invalid profile: %v, want ErrUsage", err)
	}
	if err := e.svc.ProfilePut(OwnerPrincipal, "Bad Name", exampleProfile(), false); !errors.Is(err, ErrUsage) {
		t.Fatalf("invalid name: %v, want ErrUsage", err)
	}
	ev := e.lastEvent(t, "profile")
	if ev.Actor != "owner" || ev.Decision != "allow" || ev.Reason != "add" || !strings.Contains(ev.Diff, "example-profile") {
		t.Fatalf("audit %+v, want profile add by owner with a diff", ev)
	}
	list := e.svc.ProfileList(OwnerPrincipal)
	var names []string
	for _, p := range list {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"chatgpt-codex", "example-profile"}) || !list[0].Builtin || list[1].Builtin ||
		list[1].Profile.TokenURL != exampleProfile().TokenURL {
		t.Fatalf("ProfileList = %+v", list)
	}
	// The listed profiles are copies.
	list[1].Profile.Meta[0] = "changed"
	list[0].Profile.Meta[0] = "changed"
	if e.svc.State.View().Profiles["example-profile"].Meta[0] != "account_id" {
		t.Fatal("ProfileList shares the stored profile")
	}
	if p, _ := policy.BuiltinProfile("chatgpt-codex"); p.Meta[0] != "account_id" {
		t.Fatal("ProfileList shares the built-in profile")
	}
}

func TestProfilePutBuiltinName(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.ProfilePut(OwnerPrincipal, "chatgpt-codex", exampleProfile(), true); !errors.Is(err, ErrConflict) {
		t.Fatalf("built-in name: %v, want ErrConflict", err)
	}
	if err := e.svc.ProfileRemove(OwnerPrincipal, "chatgpt-codex"); !errors.Is(err, ErrConflict) {
		t.Fatalf("remove built-in: %v, want ErrConflict", err)
	}
}

func TestProfileRemoveInUse(t *testing.T) {
	e := newEnvWith(t, withExampleProfile)
	if err := e.svc.ProfileRemove(OwnerPrincipal, "example-profile"); !errors.Is(err, ErrConflict) {
		t.Fatalf("remove of a profile a secret uses: %v, want ErrConflict", err)
	}
	if err := e.svc.ProfileRemove(OwnerPrincipal, "no-such-profile"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove of an unknown profile: %v, want ErrNotFound", err)
	}
	if err := e.svc.ProfilePut(OwnerPrincipal, "spare-profile", exampleProfile(), false); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ProfileRemove(OwnerPrincipal, "spare-profile"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.State.View().Profiles["spare-profile"]; ok {
		t.Fatal("profile still stored")
	}
	if ev := e.lastEvent(t, "profile"); ev.Reason != "rm" || ev.Decision != "allow" {
		t.Fatalf("audit %+v, want profile rm", ev)
	}
}

func TestProfileReplaceRevokesAndForgets(t *testing.T) {
	e := newEnvWith(t, withExampleProfile)
	res, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "example-dev"})
	if err != nil {
		t.Fatal(err)
	}
	other := selfLease(t, e)
	pr := exampleProfile()
	pr.MarginText = "2m"
	if err := e.svc.ProfilePut(OwnerPrincipal, "example-profile", pr, true); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.State.View().Profiles["example-profile"].MarginText; got != "2m" {
		t.Fatalf("stored margin %q, want 2m", got)
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); ok {
		t.Fatal("lease of a secret using the replaced profile is still live")
	}
	if _, ok := e.svc.Tokens.Lookup(other); !ok {
		t.Fatal("lease of a static secret was revoked")
	}
	if got := e.refresher.forgotten(); !slices.Equal(got, []string{"example-secret"}) {
		t.Fatalf("Forget calls %v, want [example-secret]", got)
	}
	if ev := e.lastEvent(t, "profile"); ev.Reason != "replace revoked=1" {
		t.Fatalf("audit %+v, want replace revoked=1", ev)
	}
	// A replace that its secrets no longer satisfy is refused.
	pr.Meta = []string{"account_id", "plan_type"}
	if err := e.svc.ProfilePut(OwnerPrincipal, "example-profile", pr, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("replace requiring meta a secret lacks: %v, want ErrConflict", err)
	}
}

func TestProfilePutUncoveredTokenHost(t *testing.T) {
	e := newEnv(t)
	e.cover("example.com")
	pr := exampleProfile()
	pr.TokenURL = "https://auth.example.net/oauth/token"
	pr.AgentRefresh, pr.AgentRefreshPath = "stub", "/oauth/token"
	err := e.svc.ProfilePut(OwnerPrincipal, "example-profile", pr, false)
	var unc *UncoveredError
	if !errors.As(err, &unc) || unc.Host != "auth.example.net" || !errors.Is(err, ErrUsage) {
		t.Fatalf("agent refresh on an uncovered host: %v, want *UncoveredError", err)
	}
	if _, ok := e.svc.State.View().Profiles["example-profile"]; ok {
		t.Fatal("profile stored although its token host is not covered")
	}
	pr.AgentRefresh, pr.AgentRefreshPath = "", ""
	if err := e.svc.ProfilePut(OwnerPrincipal, "example-profile", pr, false); err != nil {
		t.Fatalf("no agent refresh: %v, want stored", err)
	}
}
