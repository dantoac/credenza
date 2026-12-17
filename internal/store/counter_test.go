// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
)

// savedWriters saves writerData at dir/store.enc and returns the path.
func savedWriters(t *testing.T) (string, *Data) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store.enc")
	d := writerData(func(a, b *client.Client) {})
	if err := Save(path, d, "right passphrase"); err != nil {
		t.Fatal(err)
	}
	return path, d
}

func readCounterFile(t *testing.T, path string) uint64 {
	t.Helper()
	n, ok, err := ReadCounter(path)
	if err != nil || !ok {
		t.Fatalf("counter of %s: %d, %v, %v", path, n, ok, err)
	}
	return n
}

func TestSaveWritesRestoreCounter(t *testing.T) {
	path, d := savedWriters(t)
	if CounterPath(path) != path+".counter" {
		t.Fatalf("counter path %q", CounterPath(path))
	}
	fi, err := os.Stat(CounterPath(path))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("counter mode %v, want 0600", fi.Mode().Perm())
	}
	n := readCounterFile(t, path)
	if n == 0 || n != d.Counter {
		t.Fatalf("counter file %d, store %d", n, d.Counter)
	}
	got, stale, err := LoadChecked(path, "right passphrase")
	if err != nil || stale != "" {
		t.Fatalf("load: %q, %v", stale, err)
	}
	if got.Counter != n || got.Writers["writer-a"].Reauth {
		t.Fatalf("loaded counter %d writer %+v", got.Counter, got.Writers["writer-a"])
	}
	// Never a temporary file left behind.
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if e.Name() != "store.enc" && e.Name() != "store.enc.counter" {
			t.Fatalf("left %s", e.Name())
		}
	}
}

func TestCounterRisesOnEverySave(t *testing.T) {
	path, d := savedWriters(t)
	first := d.Counter
	if err := Save(path, d, "right passphrase"); err != nil {
		t.Fatal(err)
	}
	if d.Counter <= first || readCounterFile(t, path) != d.Counter {
		t.Fatalf("counter %d after %d, file %d", d.Counter, first, readCounterFile(t, path))
	}
}

// TestLoadOlderCopyMarksWriters: a copy of store.enc taken before a later
// save, put back by other means than credenza restore, gives no writer
// authority.
func TestLoadOlderCopyMarksWriters(t *testing.T) {
	path, d := savedWriters(t)
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d.Writers["writer-a"] = Writer{Epoch: 2}
	if err := Save(path, d, "right passphrase"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	got, stale, err := LoadChecked(path, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if stale != CounterDiffers {
		t.Fatalf("stale %q, want %q", stale, CounterDiffers)
	}
	for name, w := range got.Writers {
		if !w.Reauth || w.Epoch != 1 {
			t.Fatalf("writer %s = %+v, want epoch 1 marked for reauthorization", name, w)
		}
	}
	// Load does the same check.
	if got, err := Load(path, "right passphrase"); err != nil || !got.Writers["writer-b"].Reauth {
		t.Fatalf("Load: %+v, %v", got, err)
	}
}

func TestLoadWithoutCounterFileMarksWriters(t *testing.T) {
	path, _ := savedWriters(t)
	if err := os.Remove(CounterPath(path)); err != nil {
		t.Fatal(err)
	}
	got, stale, err := LoadChecked(path, "right passphrase")
	if err != nil || stale != CounterMissing {
		t.Fatalf("stale %q, %v; want %q", stale, err, CounterMissing)
	}
	if !got.Writers["writer-a"].Reauth || !got.Writers["laptop"].Reauth {
		t.Fatalf("writers %+v, want all marked", got.Writers)
	}
}

func TestLoadWithInvalidCounterFileMarksWriters(t *testing.T) {
	path, _ := savedWriters(t)
	for _, bad := range []string{"", "x\n", "12 13\n", "-1\n", "99999999999999999999999\n"} {
		if err := os.WriteFile(CounterPath(path), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		got, stale, err := LoadChecked(path, "right passphrase")
		if err != nil || stale != CounterInvalid || !got.Writers["writer-a"].Reauth {
			t.Fatalf("counter %q: stale %q, %v", bad, stale, err)
		}
	}
}

// TestLoadNewerStoreThanCounterMarksWriters: any difference fails closed,
// also a counter file behind the store.
func TestLoadNewerStoreThanCounterMarksWriters(t *testing.T) {
	path, d := savedWriters(t)
	if err := WriteCounter(path, d.Counter-1); err != nil {
		t.Fatal(err)
	}
	if got, stale, err := LoadChecked(path, "right passphrase"); err != nil || stale != CounterDiffers || !got.Writers["writer-a"].Reauth {
		t.Fatalf("stale %q, %v", stale, err)
	}
}

// TestCounterNeverRepeatsAfterLoss: when the counter file is lost the next
// value is at least the current time in Unix milliseconds, above any value
// an older copy can carry.
func TestCounterNeverRepeatsAfterLoss(t *testing.T) {
	path, d := savedWriters(t)
	if err := os.Remove(CounterPath(path)); err != nil {
		t.Fatal(err)
	}
	d.Counter = 5
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	n, err := NextCounter(path, d, now)
	if err != nil {
		t.Fatal(err)
	}
	if n < uint64(now.UnixMilli()) {
		t.Fatalf("next counter %d, want at least %d", n, now.UnixMilli())
	}
	// With a file ahead of the clock the file wins.
	if err := WriteCounter(path, uint64(now.UnixMilli())+100); err != nil {
		t.Fatal(err)
	}
	if n, err := NextCounter(path, d, now); err != nil || n != uint64(now.UnixMilli())+101 {
		t.Fatalf("next counter %d, %v", n, err)
	}
}

// TestUpgradeFromVersion3HasNoCounter: a version 3 store has no counter
// file; it loads with every writer marked, as the migration does anyway,
// and its first save writes the file.
func TestUpgradeFromVersion3HasNoCounter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.enc")
	if err := os.WriteFile(path, sealVersion(t, writerData(func(a, b *client.Client) {}), 3), 0o600); err != nil {
		t.Fatal(err)
	}
	d, stale, err := LoadChecked(path, "right passphrase")
	if err != nil || stale != CounterMissing || d.Counter != 0 {
		t.Fatalf("v3 load: counter %d, stale %q, %v", d.Counter, stale, err)
	}
	if err := Save(path, d, "right passphrase"); err != nil {
		t.Fatal(err)
	}
	if got, stale, err := LoadChecked(path, "right passphrase"); err != nil || stale != "" || !got.Writers["writer-a"].Reauth {
		t.Fatalf("after the first save: stale %q, %v, writer %+v", stale, err, got.Writers["writer-a"])
	}
}

func TestMarkReauth(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	d.Writers["writer-b"] = Writer{Epoch: 7}
	gen := d.Generation
	if n := d.MarkReauth(); n != 3 {
		t.Fatalf("marked %d, want 3", n)
	}
	if w := d.Writers["writer-b"]; !w.Reauth || w.Epoch != 7 || d.Generation != gen {
		t.Fatalf("writer-b %+v generation %d", w, d.Generation)
	}
}

func TestOpenIgnoresCounterFile(t *testing.T) {
	path, _ := savedWriters(t)
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(CounterPath(path)); err != nil {
		t.Fatal(err)
	}
	d, err := Open(blob, "right passphrase")
	if err != nil || d.Writers["writer-a"].Reauth {
		t.Fatalf("Open: %+v, %v", d, err)
	}
}

func TestCloneCopiesCounter(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	d.Counter = 42
	if d.Clone().Counter != 42 {
		t.Fatal("clone lost the counter")
	}
}

// TestCounterKeepsDependencyHash: the counter rises on every save, so it
// must not move the generation.
func TestCounterKeepsDependencyHash(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	before := d.DependencyHash()
	d.Counter = 99
	if d.DependencyHash() != before {
		t.Fatal("the counter changes the dependency hash")
	}
}

// TestCommitCounterFailure: the store is replaced, the counter file is
// not; the error says so and the next load fails closed.
func TestCommitCounterFailure(t *testing.T) {
	path, d := savedWriters(t)
	if err := os.Remove(CounterPath(path)); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory where the counter file goes fails its rename.
	if err := os.MkdirAll(filepath.Join(CounterPath(path), "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	d.Counter++
	blob, err := Seal(d, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	err = Commit(path, blob, d.Counter)
	if !errors.Is(err, ErrCounterNotSaved) {
		t.Fatalf("Commit: %v, want ErrCounterNotSaved", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, blob) {
		t.Fatal("the store was not replaced")
	}
	if _, _, err := LoadChecked(path, "right passphrase"); err == nil {
		t.Fatal("a counter path that cannot be read loads")
	}
}
