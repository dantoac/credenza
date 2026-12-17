// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

// refreshState is newState with a renewable secret "example-codex" whose
// refresh token is EXAMPLE-REFRESH-1.
func refreshState(t *testing.T) (s *State, path, backupDir string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "store.enc")
	backupDir = filepath.Join(dir, "backup")
	d := baseData()
	d.Secrets["example-codex"] = store.Secret{
		Type:         store.TypeRefresh,
		RefreshToken: "EXAMPLE-REFRESH-1",
		Profile:      "chatgpt-codex",
		Meta:         map[string]string{"account_id": "acct-example-1"},
		Binding:      policy.Binding{Hosts: []string{"example.com"}, Header: "Authorization"},
	}
	if err := store.Save(path, d, testPass); err != nil {
		t.Fatal(err)
	}
	return New(path, []byte(testPass), d, backupDir, 30, clock()), path, backupDir
}

func diskToken(t *testing.T, path string) string {
	t.Helper()
	d, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	return d.Secrets["example-codex"].RefreshToken
}

func TestRotateWritesNoBackupNoDiff(t *testing.T) {
	s, path, backupDir := refreshState(t)
	before := s.View()
	if err := s.Rotate("example-codex", "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"); err != nil {
		t.Fatal(err)
	}
	if got := diskToken(t, path); got != "EXAMPLE-REFRESH-2" {
		t.Fatalf("disk refresh token = %q", got)
	}
	if got := s.View().Secrets["example-codex"].RefreshToken; got != "EXAMPLE-REFRESH-2" {
		t.Fatalf("view refresh token = %q", got)
	}
	if got := before.Secrets["example-codex"].RefreshToken; got != "EXAMPLE-REFRESH-1" {
		t.Fatal("Rotate mutated the previously published view")
	}
	if got := listDir(t, backupDir); len(got) != 0 {
		t.Fatalf("backups after Rotate: %q", got)
	}
	// The rest of the secret is unchanged.
	sec := s.View().Secrets["example-codex"]
	if sec.Profile != "chatgpt-codex" || sec.Meta["account_id"] != "acct-example-1" || sec.Hosts[0] != "example.com" {
		t.Fatalf("secret changed beyond its refresh token: %+v", sec.Binding)
	}
}

func TestRotateStaleRefused(t *testing.T) {
	s, path, _ := refreshState(t)
	view := s.View()
	err := s.Rotate("example-codex", "EXAMPLE-REFRESH-9", "EXAMPLE-REFRESH-2")
	if !errors.Is(err, ErrRotateStale) {
		t.Fatalf("err = %v, want ErrRotateStale", err)
	}
	if strings.Contains(err.Error(), "EXAMPLE-REFRESH") {
		t.Fatal("refresh token in error")
	}
	if got := diskToken(t, path); got != "EXAMPLE-REFRESH-1" {
		t.Fatalf("disk refresh token = %q", got)
	}
	if s.View() != view {
		t.Fatal("View changed after a stale rotation")
	}
}

func TestRotateReadsDisk(t *testing.T) {
	s, path, _ := refreshState(t)
	// The owner replaced the login behind serve's published view.
	d, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	sec := d.Secrets["example-codex"]
	sec.RefreshToken = "EXAMPLE-REFRESH-3"
	d.Secrets["example-codex"] = sec
	if err := store.Save(path, d, testPass); err != nil {
		t.Fatal(err)
	}
	err = s.Rotate("example-codex", "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2")
	if !errors.Is(err, ErrRotateStale) {
		t.Fatalf("err = %v, want ErrRotateStale", err)
	}
	if got := diskToken(t, path); got != "EXAMPLE-REFRESH-3" {
		t.Fatalf("disk refresh token = %q, want the owner's", got)
	}
}

func TestRotateSaveFailureKeepsView(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	s, path, _ := refreshState(t)
	// Create the lock file first, so only the save fails.
	unlock, err := store.Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	view := s.View()

	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })

	if err := s.Rotate("example-codex", "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"); err == nil {
		t.Fatal("Rotate succeeded in a read-only store directory")
	}
	if s.View() != view {
		t.Fatal("View changed after a failed save")
	}
	if got := s.View().Secrets["example-codex"].RefreshToken; got != "EXAMPLE-REFRESH-1" {
		t.Fatalf("view refresh token = %q", got)
	}
}

func TestRotateStaticSecretRefused(t *testing.T) {
	s, path, _ := refreshState(t)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	view := s.View()
	for _, name := range []string{"example-token", "missing"} {
		if err := s.Rotate(name, "", "EXAMPLE-REFRESH-2"); !errors.Is(err, ErrRotateStale) {
			t.Fatalf("Rotate(%q) err = %v, want ErrRotateStale", name, err)
		}
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(fi.ModTime()) || after.Size() != fi.Size() {
		t.Fatal("store file changed")
	}
	if s.View() != view {
		t.Fatal("View changed")
	}
}

func TestRotateEmptyTokenRefused(t *testing.T) {
	s, path, _ := refreshState(t)
	if err := s.Rotate("example-codex", "EXAMPLE-REFRESH-1", ""); err == nil {
		t.Fatal("Rotate accepted an empty refresh token")
	}
	if got := diskToken(t, path); got != "EXAMPLE-REFRESH-1" {
		t.Fatalf("disk refresh token = %q", got)
	}
}

func TestRotateAfterPasswdFails(t *testing.T) {
	s, path, _ := refreshState(t)
	d, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(path, d, "EXAMPLE-NOT-A-SECRET-2"); err != nil {
		t.Fatal(err)
	}
	err = s.Rotate("example-codex", "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2")
	if err == nil || !strings.Contains(err.Error(), "restart serve") {
		t.Fatalf("err = %v, want one that says restart serve", err)
	}
}

// A rotation whose save reached the disk but returned an error (the
// directory sync after the rename failed) is repeated: the repeat finds
// the new token stored, succeeds and publishes the disk view.
func TestRotateIdempotentAfterWrittenSave(t *testing.T) {
	s, path, _ := refreshState(t)
	d, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	sec := d.Secrets["example-codex"]
	sec.RefreshToken = "EXAMPLE-REFRESH-2"
	d.Secrets["example-codex"] = sec
	if err := store.Save(path, d, testPass); err != nil {
		t.Fatal(err)
	}
	if got := s.View().Secrets["example-codex"].RefreshToken; got != "EXAMPLE-REFRESH-1" {
		t.Fatalf("view before the repeat = %q", got)
	}
	if err := s.Rotate("example-codex", "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"); err != nil {
		t.Fatalf("repeated Rotate = %v, want nil", err)
	}
	if got := s.View().Secrets["example-codex"].RefreshToken; got != "EXAMPLE-REFRESH-2" {
		t.Fatalf("view after the repeat = %q, want EXAMPLE-REFRESH-2", got)
	}
	if got := diskToken(t, path); got != "EXAMPLE-REFRESH-2" {
		t.Fatalf("disk refresh token = %q", got)
	}
}
