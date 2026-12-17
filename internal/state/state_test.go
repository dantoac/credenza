// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

const testPass = "EXAMPLE-NOT-A-SECRET-1"

func TestMain(m *testing.M) {
	store.DefaultIterations = store.MinIterations
	os.Exit(m.Run())
}

func baseData() *store.Data {
	return &store.Data{
		Version: 4,
		Secrets: map[string]store.Secret{
			"example-token": {
				Value:   "canary-1",
				Binding: policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"},
			},
		},
		Scopes:  map[string]policy.Scope{},
		Clients: map[string]client.Client{},
	}
}

func exampleScope(secret string) policy.Scope {
	return policy.Scope{Grants: []policy.Grant{{
		Env:     "EXAMPLE_TOKEN",
		Secret:  secret,
		TTLText: "1h",
		Allow:   []policy.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Paths: []string{"/"}}},
	}}}
}

// clock returns a now function that advances one second per call.
func clock() func() time.Time {
	t := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	return func() time.Time {
		t = t.Add(time.Second)
		return t
	}
}

// newState saves baseData to a fresh store and returns a State over it.
func newState(t *testing.T) (s *State, path, backupDir string) {
	t.Helper()
	dir := t.TempDir()
	path = filepath.Join(dir, "store.enc")
	backupDir = filepath.Join(dir, "backup")
	d := baseData()
	if err := store.Save(path, d, testPass); err != nil {
		t.Fatal(err)
	}
	return New(path, []byte(testPass), d, backupDir, 30, clock()), path, backupDir
}

func addScope(name string) func(d *store.Data) error {
	return func(d *store.Data) error {
		d.Scopes[name] = exampleScope("example-token")
		return nil
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestApplyPublishesAfterSave(t *testing.T) {
	s, path, _ := newState(t)
	before := s.View()
	diff, err := s.Apply(addScope("pool/a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.View().Scopes["pool/a"]; !ok {
		t.Fatal("View lacks the new scope")
	}
	if _, ok := before.Scopes["pool/a"]; ok {
		t.Fatal("Apply mutated the previously published view")
	}
	if got := s.View().Scopes["pool/a"].Grants[0].TTL; got != time.Hour {
		t.Fatalf("published grant TTL = %v, want 1h", got)
	}
	disk, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := disk.Scopes["pool/a"]; !ok {
		t.Fatal("disk lacks the new scope")
	}
	if !slices.ContainsFunc(diff, func(l string) bool { return strings.HasPrefix(l, "+ scope pool/a ") }) {
		t.Fatalf("diff = %q, want a + scope pool/a line", diff)
	}
}

func TestApplySaveFailureKeepsView(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	s, path, backupDir := newState(t)
	if _, err := s.Apply(addScope("pool/a")); err != nil {
		t.Fatal(err)
	}
	backups := listDir(t, backupDir)
	view := s.View()

	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })

	if _, err := s.Apply(addScope("pool/b")); err == nil || Saved(err) {
		t.Fatalf("Apply in a read-only store directory: %v, want an error that saved nothing", err)
	}
	if s.View() != view {
		t.Fatal("View changed after a failed save")
	}
	if _, ok := s.View().Scopes["pool/b"]; ok {
		t.Fatal("View holds the unsaved scope")
	}
	if got := listDir(t, backupDir); !slices.Equal(got, backups) {
		t.Fatalf("backups = %q, want %q", got, backups)
	}
}

func TestApplyValidationFailureNoWrite(t *testing.T) {
	s, path, backupDir := newState(t)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	view := s.View()
	_, err = s.Apply(func(d *store.Data) error {
		d.Scopes["pool/a"] = exampleScope("missing-secret")
		return nil
	})
	if err == nil {
		t.Fatal("Apply accepted a scope naming a missing secret")
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(fi.ModTime()) || after.Size() != fi.Size() {
		t.Fatal("store file changed after a validation failure")
	}
	if s.View() != view {
		t.Fatal("View changed after a validation failure")
	}
	if got := listDir(t, backupDir); len(got) != 0 {
		t.Fatalf("backups after a validation failure: %q", got)
	}
}

func TestApplyFnErrorNoWrite(t *testing.T) {
	s, path, _ := newState(t)
	fi, _ := os.Stat(path)
	boom := errors.New("boom")
	if _, err := s.Apply(func(d *store.Data) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	after, _ := os.Stat(path)
	if !after.ModTime().Equal(fi.ModTime()) {
		t.Fatal("store file changed after fn failed")
	}
}

func TestApplyAfterPasswdFails(t *testing.T) {
	s, path, _ := newState(t)
	view := s.View()
	if err := store.Save(path, baseData(), "EXAMPLE-NOT-A-SECRET-2"); err != nil {
		t.Fatal(err)
	}
	_, err := s.Apply(addScope("pool/a"))
	if err == nil || !strings.Contains(err.Error(), "restart serve") {
		t.Fatalf("err = %v, want one that says restart serve", err)
	}
	if s.View() != view {
		t.Fatal("View changed after the passphrase changed on disk")
	}
	if _, err := store.Load(path, "EXAMPLE-NOT-A-SECRET-2"); err != nil {
		t.Fatalf("store no longer opens with the new passphrase: %v", err)
	}
}

func TestApplyReadsDisk(t *testing.T) {
	s, path, _ := newState(t)
	// Another process adds a secret behind serve's back.
	d := baseData()
	d.Secrets["other"] = store.Secret{Value: "canary-2", Binding: policy.Binding{Header: "X-Api-Key"}}
	if err := store.Save(path, d, testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(addScope("pool/a")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.View().Secrets["other"]; !ok {
		t.Fatal("Apply dropped a change made on disk")
	}
}

func TestApplyWritesBackup(t *testing.T) {
	s, path, backupDir := newState(t)
	for i, name := range []string{"pool/a", "pool/b"} {
		if _, err := s.Apply(addScope(name)); err != nil {
			t.Fatal(err)
		}
		got := listDir(t, backupDir)
		if len(got) != i+1 {
			t.Fatalf("after Apply %d: backups = %q, want %d", i+1, got, i+1)
		}
	}
	// The newest backup holds the stored data; it differs from the store
	// file only in the reauthorization marks of the writers, which this
	// store has none of.
	got := listDir(t, backupDir)
	backup, err := store.Load(filepath.Join(backupDir, got[len(got)-1]), testPass)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(backup, disk) {
		t.Fatal("newest backup differs from the store file")
	}
}

func TestApplyBackupFailureStaysPublished(t *testing.T) {
	s, path, backupDir := newState(t)
	// A regular file where the backup directory should be.
	if err := os.WriteFile(backupDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	diff, err := s.Apply(addScope("pool/a"))
	if !errors.Is(err, ErrBackup) || !Saved(err) {
		t.Fatalf("err = %v, want ErrBackup, which Saved reports as saved", err)
	}
	if len(diff) == 0 {
		t.Fatal("no diff for a change that was saved")
	}
	if _, ok := s.View().Scopes["pool/a"]; !ok {
		t.Fatal("saved change not published after a backup failure")
	}
	disk, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := disk.Scopes["pool/a"]; !ok {
		t.Fatal("disk lacks the change")
	}
}

// TestApplyDirSyncFailureStaysPublished: the store file is replaced and
// only the sync of its directory fails. The change is on disk, so it is
// published and backed up, and Apply reports it as saved.
func TestApplyDirSyncFailureStaysPublished(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	s, path, backupDir := newState(t)
	dir := filepath.Dir(path)
	// Entries can be made and renamed, but the directory cannot be opened.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	diff, gen, err := s.ApplyGen(addScope("pool/a"))
	if cerr := os.Chmod(dir, 0o700); cerr != nil {
		t.Fatal(cerr)
	}
	if !errors.Is(err, store.ErrNotSynced) || !Saved(err) {
		t.Fatalf("err = %v, want ErrNotSynced, which Saved reports as saved", err)
	}
	if len(diff) == 0 || gen != 1 {
		t.Fatalf("diff %q, generation %d for a change that was saved, want the diff and 1", diff, gen)
	}
	if _, ok := s.View().Scopes["pool/a"]; !ok {
		t.Fatal("saved change not published after a directory sync failure")
	}
	disk, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if disk.Generation != s.View().Generation {
		t.Fatalf("disk at generation %d, view at %d", disk.Generation, s.View().Generation)
	}
	if got := listDir(t, backupDir); len(got) != 1 {
		t.Fatalf("backups %q, want one", got)
	}
}
