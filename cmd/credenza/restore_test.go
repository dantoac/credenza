// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/store"
)

// backendServed runs serve on a new state dir with the secret
// example-token and a writer "backend" that has stored the scope pool/a.
func backendServed(t *testing.T) (*served, *apiClient) {
	t.Helper()
	dir := setupDir(t)
	s := startServe(t, dir)
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	backend := s.enroll(t, "backend", map[string]any{
		"perms":        []string{"scopes", "hosts", "mint"},
		"scope_prefix": "pool/", "scope_secrets": []string{"example-token"}, "host_prefix": "pool-",
	})
	if code, out := backend.applySnapshot(t, map[string]any{"pool/a": exampleScope}, []any{}); code != http.StatusOK {
		t.Fatalf("first apply: status %d, body %s", code, out)
	}
	return s, backend
}

// rekeyBackend replaces the key of backend through the owner's command,
// the break-glass of a writer.
func rekeyBackend(t *testing.T, s *served) {
	t.Helper()
	fp := s.enrollPending(t)
	credenzaIn(t, 0, "", "client", "rekey", "-dir", s.dir, "-yes", "backend", fp)
}

// copyOut copies dir/store.enc to a file outside dir, as runbook R13 does.
func copyOut(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "store-copy.enc")
	if err := os.WriteFile(out, storeBytes(t, dir), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func loadStore(t *testing.T, dir string) *store.Data {
	t.Helper()
	d, err := store.Open(storeBytes(t, dir), pass)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// assertFenced checks that the writer c, with its old key, cannot write.
func assertFenced(t *testing.T, c *apiClient) {
	t.Helper()
	code, out := c.applySnapshot(t, map[string]any{}, []any{})
	if code != http.StatusForbidden || !strings.Contains(string(out), "reauthoriz") {
		t.Fatalf("old writer after the restore: status %d, body %s; want 403 asking for reauthorization", code, out)
	}
	if _, ok := loadStore(t, c.s.dir).Scopes["pool/a"]; !ok {
		t.Fatal("the refused write changed the store")
	}
}

func auditEvents(t *testing.T, dir, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.log"))), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		if ev["event"] == event {
			out = append(out, ev)
		}
	}
	return out
}

// TestRestoreCommandScenarioB is scenario B of the review with the
// command: a copy of store.enc made as R13 says, a rekey, then
// credenza restore of the copy. The old key gets no authority.
func TestRestoreCommandScenarioB(t *testing.T) {
	s, backend := backendServed(t)
	copied := copyOut(t, s.dir)
	rekeyBackend(t, s)
	if code := s.stop(); code != 0 {
		t.Fatalf("serve exited %d", code)
	}

	f := credenza(t, 0, []string{pass}, "restore", "-dir", s.dir, copied)
	if !strings.Contains(f.errb.String(), "store restored") || !strings.Contains(f.errb.String(), "1 writer") {
		t.Fatalf("restore stderr %q", f.errb)
	}
	s = startServe(t, s.dir)
	backend.s = s
	assertFenced(t, backend)
	evs := auditEvents(t, s.dir, "restore")
	if len(evs) != 1 || evs[0]["actor"] != "owner" || evs[0]["decision"] != "allow" || !strings.HasPrefix(evs[0]["reason"].(string), "restore writers=1 ") {
		t.Fatalf("restore audit events %v", evs)
	}
}

// TestCopiedBackStoreScenarioB is scenario B by other means: the copy is
// put back with a plain file copy. serve finds the restore counter
// different, marks every writer and audits it.
func TestCopiedBackStoreScenarioB(t *testing.T) {
	s, backend := backendServed(t)
	copied := copyOut(t, s.dir)
	rekeyBackend(t, s)
	if code := s.stop(); code != 0 {
		t.Fatalf("serve exited %d", code)
	}
	blob, err := os.ReadFile(copied)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "store.enc"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	s = startServe(t, s.dir)
	backend.s = s
	assertFenced(t, backend)
	evs := auditEvents(t, s.dir, "restore")
	if len(evs) != 1 || evs[0]["decision"] != "deny" || evs[0]["reason"] != "counter-differs writers=1" {
		t.Fatalf("restore audit events %v", evs)
	}
	// serve saved the marks with a counter that matches again.
	d := loadStore(t, s.dir)
	if !d.Writers["backend"].Reauth {
		t.Fatalf("saved writer %+v, want the mark", d.Writers["backend"])
	}
	if n, ok, err := store.ReadCounter(filepath.Join(s.dir, "store.enc")); err != nil || !ok || n != d.Counter {
		t.Fatalf("counter file %d, %v, %v; store %d", n, ok, err, d.Counter)
	}
}

// sealV3 seals d as credenza 3.0 did: data version 3, without the
// generation and the writers.
func sealV3(t *testing.T, d *store.Data) []byte {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["version"] = 3
	for _, k := range []string{"generation", "writers", "retired", "counter"} {
		delete(m, k)
	}
	plain, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	const headerSize = 4 + 1 + 4 + 16 + 12
	header := make([]byte, headerSize, headerSize+len(plain)+16)
	copy(header, "CRZS")
	header[4] = 1
	binary.BigEndian.PutUint32(header[5:9], uint32(store.MinIterations))
	if _, err := rand.Read(header[9:37]); err != nil {
		t.Fatal(err)
	}
	key, err := pbkdf2.Key(sha256.New, pass, header[9:25], store.MinIterations, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(header, header[25:37], plain, bytes.Clone(header))
}

// TestRestoreVersion3BackupScenarioA is scenario A of the review: a data
// version 3 backup restored after the writer's key was replaced, with the
// command and with a plain copy. The old key gets no authority.
func TestRestoreVersion3BackupScenarioA(t *testing.T) {
	for _, how := range []string{"command", "copy"} {
		t.Run(how, func(t *testing.T) {
			s, backend := backendServed(t)
			v3 := filepath.Join(t.TempDir(), "store-v3.enc")
			if err := os.WriteFile(v3, sealV3(t, loadStore(t, s.dir)), 0o600); err != nil {
				t.Fatal(err)
			}
			rekeyBackend(t, s)
			if code := s.stop(); code != 0 {
				t.Fatalf("serve exited %d", code)
			}
			if how == "command" {
				credenza(t, 0, []string{pass}, "restore", "-dir", s.dir, v3)
			} else {
				blob, err := os.ReadFile(v3)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(s.dir, "store.enc"), blob, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s = startServe(t, s.dir)
			backend.s = s
			assertFenced(t, backend)
		})
	}
}

// TestRestoreMarksWritersOnly: the restored store is the file with every
// writer marked and a new restore counter; generation, epochs and content
// are the file's. The replaced store is kept under backup/.
func TestRestoreMarksWritersOnly(t *testing.T) {
	s, backend := backendServed(t)
	copied := copyOut(t, s.dir)
	want, err := store.Open(mustRead(t, copied), pass)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := backend.applySnapshot(t, map[string]any{"pool/a": exampleScope, "pool/b": exampleScope}, []any{}); code != http.StatusOK {
		t.Fatalf("second apply: %d %s", code, out)
	}
	if code := s.stop(); code != 0 {
		t.Fatalf("serve exited %d", code)
	}
	replaced := storeBytes(t, s.dir)
	before, ok, err := store.ReadCounter(filepath.Join(s.dir, "store.enc"))
	if err != nil || !ok {
		t.Fatalf("counter before: %v %v", ok, err)
	}
	backups := backupCount(t, s.dir)

	credenza(t, 0, []string{pass}, "restore", "-dir", s.dir, copied)

	got := loadStore(t, s.dir)
	if got.Generation != want.Generation || len(got.Scopes) != len(want.Scopes) || len(got.Writers) != len(want.Writers) {
		t.Fatalf("restored generation %d scopes %d writers %d; file had %d, %d, %d",
			got.Generation, len(got.Scopes), len(got.Writers), want.Generation, len(want.Scopes), len(want.Writers))
	}
	for name, w := range got.Writers {
		if !w.Reauth || w.Epoch != want.Writers[name].Epoch {
			t.Fatalf("writer %s = %+v, want epoch %d marked", name, w, want.Writers[name].Epoch)
		}
	}
	n, ok, err := store.ReadCounter(filepath.Join(s.dir, "store.enc"))
	if err != nil || !ok || n != got.Counter || n <= before {
		t.Fatalf("counter file %d (was %d), store %d, %v", n, before, got.Counter, err)
	}
	if backupCount(t, s.dir) != backups+1 {
		t.Fatalf("backups %d, want %d: the replaced store is not kept", backupCount(t, s.dir), backups+1)
	}
	found := false
	entries, _ := os.ReadDir(filepath.Join(s.dir, "backup"))
	for _, e := range entries {
		if bytes.Equal(mustRead(t, filepath.Join(s.dir, "backup", e.Name())), replaced) {
			found = true
		}
	}
	if !found {
		t.Fatal("no backup holds the replaced store")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRestoreRefusedWhileServing(t *testing.T) {
	dir := setupDir(t)
	copied := copyOut(t, dir)
	s := startServe(t, dir)
	before := storeBytes(t, dir)
	f := credenza(t, 1, []string{pass}, "restore", "-dir", dir, copied)
	if !strings.Contains(f.errb.String(), "serve is running") || len(f.prompts) != 0 {
		t.Fatalf("stderr %q, prompts %q", f.errb, f.prompts)
	}
	if !bytes.Equal(storeBytes(t, dir), before) {
		t.Fatal("the store changed")
	}
	s.stop()
}

func TestRestoreWrongPassphrase(t *testing.T) {
	dir := setupDir(t)
	copied := copyOut(t, dir)
	before := storeBytes(t, dir)
	credenza(t, 1, []string{"not the passphrase"}, "restore", "-dir", dir, copied)
	if !bytes.Equal(storeBytes(t, dir), before) {
		t.Fatal("the store changed")
	}
}

// TestRestoreNeedsCurrentPassphrase: a file sealed under an older
// passphrase is refused; the passphrase must open the current store and
// the file.
func TestRestoreNeedsCurrentPassphrase(t *testing.T) {
	dir := setupDir(t)
	copied := copyOut(t, dir)
	credenza(t, 0, []string{pass, newPass, newPass}, "passwd", "-dir", dir)
	before := storeBytes(t, dir)
	for _, p := range []string{pass, newPass} {
		f := credenza(t, 1, []string{p}, "restore", "-dir", dir, copied)
		assertOneLine(t, f.errb.String())
	}
	if !bytes.Equal(storeBytes(t, dir), before) {
		t.Fatal("the store changed")
	}
}

func TestRestoreMissingFile(t *testing.T) {
	dir := setupDir(t)
	f := credenza(t, 1, []string{pass}, "restore", "-dir", dir, filepath.Join(dir, "absent.enc"))
	if len(f.prompts) != 0 {
		t.Fatalf("prompted %q for a missing file", f.prompts)
	}
}

func TestRestoreUsage(t *testing.T) {
	dir := setupDir(t)
	credenza(t, 2, nil, "restore", "-dir", dir)
}

// TestRestoreIntoEmptyDir: with the store lost, restore installs the file
// in the state dir.
func TestRestoreIntoEmptyDir(t *testing.T) {
	dir := setupDir(t)
	copied := copyOut(t, dir)
	empty := tempStateDir(t)
	credenza(t, 0, []string{pass}, "restore", "-dir", empty, copied)
	if _, stale, err := store.LoadChecked(filepath.Join(empty, "store.enc"), pass); err != nil || stale != "" {
		t.Fatalf("restored store: stale %q, %v", stale, err)
	}
}

func TestInitWritesCounter(t *testing.T) {
	dir := initStore(t)
	if _, stale, err := store.LoadChecked(filepath.Join(dir, "store.enc"), pass); err != nil || stale != "" {
		t.Fatalf("new store: stale %q, %v", stale, err)
	}
}

// TestOfflineEditNotesStaleCounter: an offline verb that loads a store put
// back by other means says so and audits it, as serve does, before it
// saves the marks with a matching counter.
func TestOfflineEditNotesStaleCounter(t *testing.T) {
	dir := setupDir(t)
	copied := copyOut(t, dir)
	credenza(t, 0, []string{pass, newPass, newPass}, "passwd", "-dir", dir)
	if err := os.WriteFile(filepath.Join(dir, "store.enc"), mustRead(t, copied), 0o600); err != nil {
		t.Fatal(err)
	}
	f := credenza(t, 0, []string{pass, newPass, newPass}, "passwd", "-dir", dir)
	if !strings.Contains(f.errb.String(), "restore counter") {
		t.Fatalf("passwd stderr %q, want a restore counter warning", f.errb)
	}
	evs := auditEvents(t, dir, "restore")
	if len(evs) != 1 || evs[0]["decision"] != "deny" || evs[0]["reason"] != "counter-differs writers=0" {
		t.Fatalf("restore audit events %v", evs)
	}
	if _, stale, err := store.LoadChecked(filepath.Join(dir, "store.enc"), newPass); err != nil || stale != "" {
		t.Fatalf("after passwd: stale %q, %v", stale, err)
	}
}
