// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/store"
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
