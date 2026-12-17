// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

// applyGen runs fn through ApplyGen and checks that the generation it
// returns is the published one.
func applyGen(t *testing.T, s *State, fn func(d *store.Data) error) uint64 {
	t.Helper()
	_, gen, err := s.ApplyGen(fn)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.View().Generation; got != gen {
		t.Fatalf("ApplyGen returned generation %d, published %d", gen, got)
	}
	return gen
}

func TestScopesSnapshotGeneration(t *testing.T) {
	s, path, _ := newState(t)
	if g := s.View().Generation; g != 0 {
		t.Fatalf("generation of a store without scopes or clients = %d, want 0", g)
	}
	if g := applyGen(t, s, addScope("pool/a")); g != 1 {
		t.Fatalf("generation after adding a scope = %d, want 1", g)
	}
	// The same scope again changes nothing the snapshot depends on.
	if g := applyGen(t, s, addScope("pool/a")); g != 1 {
		t.Fatalf("generation after a no-op = %d, want 1", g)
	}
	if g := applyGen(t, s, func(d *store.Data) error { delete(d.Scopes, "pool/a"); return nil }); g != 2 {
		t.Fatalf("generation after removing a scope = %d, want 2", g)
	}
	// fn cannot set the generation itself.
	if g := applyGen(t, s, func(d *store.Data) error { d.Generation = 40; return nil }); g != 2 {
		t.Fatalf("generation after fn set it = %d, want 2", g)
	}
	disk, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if disk.Generation != 2 {
		t.Fatalf("stored generation %d, want 2", disk.Generation)
	}
}

func TestHostsSnapshotGeneration(t *testing.T) {
	s, _, _ := newState(t)
	secret, err := client.NewProxySecret()
	if err != nil {
		t.Fatal(err)
	}
	g := applyGen(t, s, func(d *store.Data) error {
		d.Clients["pool-1"] = client.Client{ProxySecret: secret, Perms: []client.Perm{client.Proxy}, CreatedBy: "owner"}
		return nil
	})
	if g != 1 {
		t.Fatalf("generation after adding a host = %d, want 1", g)
	}
	other, err := client.NewProxySecret()
	if err != nil {
		t.Fatal(err)
	}
	// A new proxy secret is not part of what a snapshot shows.
	if g := applyGen(t, s, func(d *store.Data) error {
		c := d.Clients["pool-1"]
		c.ProxySecret = other
		d.Clients["pool-1"] = c
		return nil
	}); g != 1 {
		t.Fatalf("generation after a proxy secret change = %d, want 1", g)
	}
	if g := applyGen(t, s, func(d *store.Data) error { delete(d.Clients, "pool-1"); return nil }); g != 2 {
		t.Fatalf("generation after removing a host = %d, want 2", g)
	}
}

func TestSecretMetadataChangeBumpsSnapshotGeneration(t *testing.T) {
	s, _, _ := newState(t)
	g := applyGen(t, s, func(d *store.Data) error {
		sec := d.Secrets["example-token"]
		sec.Value = "canary-2"
		d.Secrets["example-token"] = sec
		return nil
	})
	if g != 0 {
		t.Fatalf("generation after a value change = %d, want 0", g)
	}
	g = applyGen(t, s, func(d *store.Data) error {
		sec := d.Secrets["example-token"]
		sec.Hosts = []string{"api.example.com", "uploads.example.com"}
		d.Secrets["example-token"] = sec
		return nil
	})
	if g != 1 {
		t.Fatalf("generation after a binding change = %d, want 1", g)
	}
}

func TestProfileChangeKeepsSnapshotGeneration(t *testing.T) {
	s, _, _ := newState(t)
	g := applyGen(t, s, func(d *store.Data) error {
		d.Profiles = map[string]policy.Profile{"example-profile": exampleProfile()}
		return nil
	})
	if g != 0 {
		t.Fatalf("generation after a profile change = %d, want 0", g)
	}
	// A profile a renewable secret uses: a change outside the routing
	// (client id, extra members, lifetime, margin, encoding, scheme) keeps
	// the generation, with or without agent refresh.
	for _, mode := range []string{"", "stub"} {
		s, _, _ := newState(t)
		g := applyGen(t, s, routedSecret(func(pr *policy.Profile) { setRouting(pr, mode) }))
		if g != 1 {
			t.Fatalf("mode %q: generation after adding a renewable secret = %d, want 1", mode, g)
		}
		g = applyGen(t, s, editProfile(func(pr *policy.Profile) {
			pr.ClientID = "other-client"
			pr.Extra = map[string]string{"audience": "EXAMPLE-NOT-A-SECRET-EXTRA"}
			pr.Lifetime = []string{"1h"}
			pr.MarginText = "10m"
			pr.Encoding = "json"
			pr.Scheme = "Token"
		}))
		if g != 1 {
			t.Fatalf("mode %q: generation after a profile change outside the routing = %d, want 1", mode, g)
		}
	}
}

func TestProfileRoutingChangeBumpsSnapshotGeneration(t *testing.T) {
	s, _, _ := newState(t)
	if g := applyGen(t, s, routedSecret(func(pr *policy.Profile) { setRouting(pr, "stub") })); g != 1 {
		t.Fatalf("generation after adding a renewable secret = %d, want 1", g)
	}
	steps := []struct {
		what string
		edit func(pr *policy.Profile)
	}{
		{"agent_refresh stub to deny", func(pr *policy.Profile) { pr.AgentRefresh = "deny" }},
		{"token_url", func(pr *policy.Profile) { pr.TokenURL = "https://login.example.com/oauth/token" }},
		{"agent_refresh_path", func(pr *policy.Profile) { pr.AgentRefreshPath = "/oauth/v2/token" }},
		{"agent refresh removed", func(pr *policy.Profile) { setRouting(pr, "") }},
		{"agent refresh added", func(pr *policy.Profile) { setRouting(pr, "stub") }},
	}
	for i, st := range steps {
		if g := applyGen(t, s, editProfile(st.edit)); g != uint64(i+2) {
			t.Fatalf("generation after %s = %d, want %d", st.what, g, i+2)
		}
	}
	// Without agent refresh the token URL is not public routing: a change
	// to it alone keeps the generation.
	applyGen(t, s, editProfile(func(pr *policy.Profile) { setRouting(pr, "") }))
	g := s.View().Generation
	if got := applyGen(t, s, editProfile(func(pr *policy.Profile) { pr.TokenURL = "https://auth.example.com/oauth/token" })); got != g {
		t.Fatalf("generation after a token URL change without agent refresh = %d, want %d", got, g)
	}
}

// setRouting sets the agent refresh mode of pr and its path, or clears
// both for mode "".
func setRouting(pr *policy.Profile, mode string) {
	pr.AgentRefresh, pr.AgentRefreshPath = mode, ""
	if mode != "" {
		pr.AgentRefreshPath = "/oauth/token"
	}
}

// routedSecret stores example-profile, changed by edit, and the
// renewable secret example-refresh on it.
func routedSecret(edit func(pr *policy.Profile)) func(d *store.Data) error {
	return func(d *store.Data) error {
		pr := exampleProfile()
		edit(&pr)
		d.Profiles = map[string]policy.Profile{"example-profile": pr}
		d.Secrets["example-refresh"] = store.Secret{
			Type: store.TypeRefresh, RefreshToken: "EXAMPLE-NOT-A-SECRET-REFRESH", Profile: "example-profile",
			Meta:    map[string]string{"account_id": "public-id"},
			Binding: policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"},
		}
		return nil
	}
}

// editProfile changes the stored example-profile with edit.
func editProfile(edit func(pr *policy.Profile)) func(d *store.Data) error {
	return func(d *store.Data) error {
		pr := d.Profiles["example-profile"]
		edit(&pr)
		d.Profiles = map[string]policy.Profile{"example-profile": pr}
		return nil
	}
}

func TestApplyBackupNeedsReauthorization(t *testing.T) {
	s, _, backupDir := newState(t)
	pub := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	applyGen(t, s, func(d *store.Data) error {
		d.Clients["writer"] = client.Client{Key: pub, Perms: []client.Perm{client.Scopes}, ScopePrefix: "pool/", CreatedBy: "owner"}
		d.Writers = map[string]store.Writer{"writer": {Epoch: 1}}
		return nil
	})
	if s.View().Writers["writer"].Reauth {
		t.Fatal("the live store marks the writer for reauthorization")
	}
	names := listDir(t, backupDir)
	if len(names) != 1 {
		t.Fatalf("backups = %q, want one", names)
	}
	restored, err := store.Load(filepath.Join(backupDir, names[0]), testPass)
	if err != nil {
		t.Fatal(err)
	}
	if w := restored.Writers["writer"]; !w.Reauth || w.Epoch != 1 {
		t.Fatalf("backup writer = %+v, want epoch 1 marked for reauthorization", w)
	}
	if restored.Generation != s.View().Generation {
		t.Fatalf("backup generation %d, store %d", restored.Generation, s.View().Generation)
	}
	if _, err := os.Stat(backupDir); err != nil {
		t.Fatal(err)
	}
}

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

func TestDiffShowsRetired(t *testing.T) {
	s, _, _ := newState(t)
	if _, err := s.Apply(addScope("pool/a")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		fn   func(d *store.Data) error
		want string
	}{
		{func(d *store.Data) error { d.Retired = map[string]bool{"pool/a": true}; return nil }, "~ scope pool/a retired=true"},
		{func(d *store.Data) error { delete(d.Retired, "pool/a"); return nil }, "~ scope pool/a retired=null"},
	} {
		if diff, err := s.Apply(c.fn); err != nil || len(diff) != 1 || diff[0] != c.want {
			t.Fatalf("diff %q, %v; want %q", diff, err, c.want)
		}
	}
}
