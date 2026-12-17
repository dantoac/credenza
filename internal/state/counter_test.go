// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"fmt"
	"os"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/store"
)

const writerKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func addWriter(d *store.Data) error {
	d.Clients["writer"] = client.Client{Key: writerKey, Perms: []client.Perm{client.Scopes}, ScopePrefix: "pool/", CreatedBy: "owner"}
	if d.Writers == nil {
		d.Writers = map[string]store.Writer{}
	}
	d.Writers["writer"] = store.Writer{Epoch: 1}
	return nil
}

func diskCounter(t *testing.T, path string) uint64 {
	t.Helper()
	n, ok, err := store.ReadCounter(path)
	if err != nil || !ok {
		t.Fatalf("counter file: %d, %v, %v", n, ok, err)
	}
	return n
}

func TestApplyWritesCounter(t *testing.T) {
	s, path, _ := newState(t)
	before := diskCounter(t, path)
	applyGen(t, s, addScope("pool/a"))
	n := diskCounter(t, path)
	if n <= before || s.View().Counter != n {
		t.Fatalf("counter file %d (was %d), view %d", n, before, s.View().Counter)
	}
	d, stale, err := store.LoadChecked(path, testPass)
	if err != nil || stale != "" || d.Counter != n {
		t.Fatalf("disk store counter %d, stale %q, %v", d.Counter, stale, err)
	}
}

// TestApplyOnCopiedBackStoreMarksWriters: a copy of store.enc put back by
// other means while serve runs is caught by the next change, which saves
// every writer marked for reauthorization and a counter that matches.
func TestApplyOnCopiedBackStoreMarksWriters(t *testing.T) {
	s, path, _ := newState(t)
	applyGen(t, s, addWriter)
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	applyGen(t, s, func(d *store.Data) error { d.Writers["writer"] = store.Writer{Epoch: 2}; return nil })
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	var seen store.Writer
	applyGen(t, s, func(d *store.Data) error {
		seen = d.Writers["writer"]
		return nil
	})
	if !seen.Reauth || seen.Epoch != 1 {
		t.Fatalf("the change saw writer %+v, want epoch 1 marked", seen)
	}
	d, stale, err := store.LoadChecked(path, testPass)
	if err != nil || stale != "" {
		t.Fatalf("after the change: stale %q, %v", stale, err)
	}
	if w := d.Writers["writer"]; !w.Reauth {
		t.Fatalf("saved writer %+v, want the mark kept", w)
	}
	if !s.View().Writers["writer"].Reauth {
		t.Fatal("published writer not marked")
	}
}

func TestRotateWritesCounter(t *testing.T) {
	s, path, _ := refreshState(t)
	before := diskCounter(t, path)
	if err := s.Rotate("example-codex", "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"); err != nil {
		t.Fatal(err)
	}
	if n := diskCounter(t, path); n <= before || s.View().Counter != n {
		t.Fatalf("counter file %d (was %d), view %d", n, before, s.View().Counter)
	}
}

// TestCounterFailureIsSaved: a store replaced without its counter file is
// a saved change; the next load fails closed on it.
func TestCounterFailureIsSaved(t *testing.T) {
	if !Saved(fmt.Errorf("x: %w", store.ErrCounterNotSaved)) {
		t.Fatal("Saved does not report a missing counter file as saved")
	}
}
