// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func backupFixture(t *testing.T) (storePath, dir string) {
	t.Helper()
	root := t.TempDir()
	storePath = filepath.Join(root, "store.enc")
	if err := os.WriteFile(storePath, []byte("EXAMPLE-NOT-A-STORE"), 0o600); err != nil {
		t.Fatal(err)
	}
	return storePath, filepath.Join(root, "backup")
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestBackupKeepsNewest(t *testing.T) {
	storePath, dir := backupFixture(t)
	start := time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC)
	var names []string
	for i := range 32 {
		now := start.Add(time.Duration(i) * time.Second)
		if err := Backup(storePath, dir, 30, now); err != nil {
			t.Fatal(err)
		}
		names = append(names, "store-"+now.Format("20060102T150405.000000000Z")+".enc")
	}
	got := listDir(t, dir)
	if !slices.Equal(got, names[2:]) {
		t.Fatalf("dir holds %v, want %v", got, names[2:])
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o700 {
		t.Fatalf("dir mode %o, want 700", mode)
	}
	for _, n := range got {
		p := filepath.Join(dir, n)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if mode := fi.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode %o, want 600", n, mode)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, []byte("EXAMPLE-NOT-A-STORE")) {
			t.Fatalf("%s holds %q", n, b)
		}
	}
}

func TestBackupFailureLeavesOldCopies(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	storePath, dir := backupFixture(t)
	start := time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC)
	for i := range 3 {
		if err := Backup(storePath, dir, 2, start.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	before := listDir(t, dir)
	if len(before) != 2 {
		t.Fatalf("dir holds %v, want 2 copies", before)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := Backup(storePath, dir, 2, start.Add(time.Hour)); err == nil {
		t.Fatal("Backup into a read-only directory succeeded")
	}
	if after := listDir(t, dir); !slices.Equal(after, before) {
		t.Fatalf("dir holds %v after the failure, want %v", after, before)
	}
}

func TestBackupRejectsKeep(t *testing.T) {
	storePath, dir := backupFixture(t)
	if err := Backup(storePath, dir, 0, time.Now()); err == nil {
		t.Fatal("keep 0 accepted")
	}
}

func TestBackupRestrictsExistingDir(t *testing.T) {
	storePath, dir := backupFixture(t)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Backup(storePath, dir, 30, time.Now()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o700 {
		t.Fatalf("dir mode %o, want 700", mode)
	}
}

func TestBackupKeepsJustWritten(t *testing.T) {
	storePath, dir := backupFixture(t)
	later := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)
	earlier := later.Add(-time.Hour) // the clock went back between saves
	for _, now := range []time.Time{later, earlier} {
		if err := Backup(storePath, dir, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"store-" + earlier.Format(backupTimeFormat) + ".enc"}
	if got := listDir(t, dir); !slices.Equal(got, want) {
		t.Fatalf("dir holds %v, want %v", got, want)
	}
}
