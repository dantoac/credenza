// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/store"
)

const (
	v2Secret   = "EXAMPLE-NOT-A-SECRET-v2-1"
	v2Unused   = "EXAMPLE-NOT-A-SECRET-v2-2"
	v2Policy   = `{"version":1,"projects":{"example/app":[{"env":"EXAMPLE_TOKEN","secret":"example-app","ttl":"8h","token_prefix":"ex-","allow":[{"host":"api.example.com","methods":["GET"],"paths":["/v1/"]}]},{"env":"EXAMPLE_OTHER","secret":"example-app","ttl":"1h","allow":[{"host":"files.example.com","methods":["GET","POST"],"paths":["/"]}]}]}}`
	v2Iter     = store.MinIterations
	v2PolicyFn = "policy.json"
)

// sealV2 reproduces the credenza 2 store: magic "FBST", format version 1
// and a JSON payload {"version":1,"secrets":{...},"ca":{...}}.
func sealV2(t *testing.T, d *store.DataV2, passphrase string) []byte {
	t.Helper()
	plain, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	const headerSize = 4 + 1 + 4 + 16 + 12
	header := make([]byte, headerSize, headerSize+len(plain)+16)
	copy(header, "FBST")
	header[4] = 1
	binary.BigEndian.PutUint32(header[5:9], uint32(v2Iter))
	if _, err := rand.Read(header[9:37]); err != nil {
		t.Fatal(err)
	}
	key, err := pbkdf2.Key(sha256.New, passphrase, header[9:25], v2Iter, 32)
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

// v2Dir returns a state dir with a credenza 2 store (a CA, the secrets
// example-app and unused) and policyText as policy.json.
func v2Dir(t *testing.T, policyText string) string {
	t.Helper()
	dir := tempStateDir(t)
	certPEM, keyPEM, err := ca.New(ca.DefaultName, []string{"example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	blob := sealV2(t, &store.DataV2{
		Version: 1,
		Secrets: map[string]string{"example-app": v2Secret, "unused": v2Unused},
		CA:      &store.CA{CertPEM: string(certPEM), KeyPEM: string(keyPEM)},
	}, pass)
	if err := os.WriteFile(filepath.Join(dir, "store.enc"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, v2PolicyFn), []byte(policyText), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func readBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// assertV2Intact checks that the v2 store and policy are still in place,
// byte for byte, and that no copy or temporary file was left.
func assertV2Intact(t *testing.T, dir string, store2, policy2 []byte) {
	t.Helper()
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "store.enc")), store2) {
		t.Fatal("store.enc changed")
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, v2PolicyFn)), policy2) {
		t.Fatal("policy.json changed")
	}
	if _, err := store.LoadV2(filepath.Join(dir, "store.enc"), pass); err != nil {
		t.Fatalf("v2 store no longer opens: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		switch e.Name() {
		case "store.enc", v2PolicyFn, "store.enc.lock":
		default:
			t.Fatalf("unexpected %s left in the state dir", e.Name())
		}
	}
}

func TestMigrateV2ToV3(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	f := credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
	if len(f.prompts) != 1 {
		t.Fatalf("prompted %q, want one passphrase", f.prompts)
	}
	// The migrated store has its restore counter, and the temporary one
	// left none behind.
	d, stale, err := store.LoadChecked(filepath.Join(dir, "store.enc"), pass)
	if err != nil || stale != "" {
		t.Fatalf("migrated store: stale %q, %v", stale, err)
	}
	assertNotExist(t, store.CounterPath(filepath.Join(dir, "store.enc.v3.tmp")))
	if d.Version != store.DataVersion || d.Identity == nil || d.CA == nil {
		t.Fatalf("data %+v: want version 3 with identity and CA", d)
	}
	s, ok := d.Secrets["example-app"]
	if !ok {
		t.Fatal("secret example-app missing")
	}
	if s.Type != store.TypeStatic || s.Value != v2Secret || s.Header != "Authorization" {
		t.Fatalf("secret %+v: want static, same value, header Authorization", s)
	}
	if !slices.Equal(s.Hosts, []string{"api.example.com", "files.example.com"}) {
		t.Fatalf("hosts %v, want the union of the rules' hosts", s.Hosts)
	}
	if len(d.Profiles) != 0 || len(d.Clients) != 0 {
		t.Fatalf("profiles %v, clients %v: want none", d.Profiles, d.Clients)
	}
	sc, ok := d.Scopes["example/app"]
	if !ok || len(d.Scopes) != 1 || len(sc.Grants) != 2 {
		t.Fatalf("scopes %+v: want example/app with two grants", d.Scopes)
	}
	if g := sc.Grants[0]; g.Env != "EXAMPLE_TOKEN" || g.TokenPrefix != "ex-" || g.TTLText != "8h" {
		t.Fatalf("grant %+v not copied", g)
	}
	key, err := identityKey(d)
	if err != nil {
		t.Fatal(err)
	}
	fp := sign.Fingerprint(key.Public().(ed25519.PublicKey))
	if !strings.Contains(f.out.String(), fp) {
		t.Fatalf("stdout %q lacks the server fingerprint %s", f.out, fp)
	}
	if !strings.Contains(f.out.String(), "example/app") {
		t.Fatalf("stdout %q lacks the scope", f.out)
	}
	for _, text := range []string{f.out.String(), f.errb.String()} {
		if strings.Contains(text, v2Secret) || strings.Contains(text, v2Unused) {
			t.Fatalf("output %q shows a secret value", text)
		}
	}
	// serve starts on the migrated store.
	s2 := startServe(t, dir)
	if s2.stop() != 0 {
		t.Fatalf("serve exited with an error; stderr %q", s2.io.errb)
	}
}

func TestMigrateUnusedSecretListed(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	f := credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
	const want = "unused: unused (no hosts); to bind it: credenza secret add -replace -host <host> unused (asks for the value again)"
	found := false
	for _, l := range strings.Split(f.out.String(), "\n") {
		if l == want {
			found = true
		}
		if strings.HasPrefix(l, "unused: example-app") {
			t.Fatalf("used secret listed as unused: %q", l)
		}
	}
	if !found {
		t.Fatalf("stdout %q lacks the line %q", f.out, want)
	}
	d, err := store.Load(filepath.Join(dir, "store.enc"), pass)
	if err != nil {
		t.Fatal(err)
	}
	u := d.Secrets["unused"]
	if len(u.Hosts) != 0 || u.Value != v2Unused || u.Type != store.TypeStatic {
		t.Fatalf("unused secret %+v: want no hosts, same value", u)
	}
}

func TestMigrateKeepsV2Copies(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	store2 := readBytes(t, filepath.Join(dir, "store.enc"))
	policy2 := readBytes(t, filepath.Join(dir, v2PolicyFn))
	credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "store.enc.v2")), store2) {
		t.Fatal("store.enc.v2 differs from the original store")
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "policy.json.v2")), policy2) {
		t.Fatal("policy.json.v2 differs from the original policy")
	}
	if _, err := os.Stat(filepath.Join(dir, v2PolicyFn)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("policy.json still in place: %v", err)
	}
	if _, err := store.LoadV2(filepath.Join(dir, "store.enc.v2"), pass); err != nil {
		t.Fatalf("the v2 copy does not open: %v", err)
	}
	for _, name := range []string{"store.enc", "store.enc.v2", "policy.json.v2"} {
		assertMode(t, filepath.Join(dir, name))
	}
	// A second run finds a v3 store and leaves the copies alone.
	credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "store.enc.v2")), store2) {
		t.Fatal("a second migrate changed store.enc.v2")
	}
}

func TestMigrateRemovesBrokerSocket(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	// A socket file nobody listens on, as a serve that died leaves.
	l, err := net.Listen("unix", filepath.Join(run, "broker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
	if _, err := os.Lstat(filepath.Join(run, "broker.sock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("broker.sock still there: %v", err)
	}
}

func TestMigrateRefusesV3(t *testing.T) {
	dir := initStore(t)
	before := storeBytes(t, dir)
	f := credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
	assertOneLine(t, f.errb.String())
	if !strings.Contains(f.errb.String(), "already credenza 3") {
		t.Fatalf("stderr %q", f.errb)
	}
	if len(f.prompts) != 0 {
		t.Fatalf("prompted %q before refusing", f.prompts)
	}
	if !bytes.Equal(before, storeBytes(t, dir)) {
		t.Fatal("store.enc changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".v2") {
			t.Fatalf("%s created for a v3 store", e.Name())
		}
	}
}

func TestMigrateWrongPassphraseNoChange(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	store2 := readBytes(t, filepath.Join(dir, "store.enc"))
	policy2 := readBytes(t, filepath.Join(dir, v2PolicyFn))
	f := credenza(t, 1, []string{"not the passphrase"}, "migrate", "-dir", dir)
	assertOneLine(t, f.errb.String())
	if !strings.Contains(f.errb.String(), "wrong passphrase") {
		t.Fatalf("stderr %q", f.errb)
	}
	assertV2Intact(t, dir, store2, policy2)
}

func TestMigrateRefusedWhileServing(t *testing.T) {
	for _, sock := range []string{"admin.sock", "broker.sock"} {
		t.Run(sock, func(t *testing.T) {
			dir := v2Dir(t, v2Policy)
			store2 := readBytes(t, filepath.Join(dir, "store.enc"))
			policy2 := readBytes(t, filepath.Join(dir, v2PolicyFn))
			run := filepath.Join(dir, "run")
			if err := os.Mkdir(run, 0o700); err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("unix", filepath.Join(run, sock))
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			f := credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
			assertOneLine(t, f.errb.String())
			if !strings.Contains(f.errb.String(), "credenza serve is running") {
				t.Fatalf("stderr %q", f.errb)
			}
			if len(f.prompts) != 0 {
				t.Fatalf("prompted %q before refusing", f.prompts)
			}
			l.Close()
			if err := os.Remove(filepath.Join(run, sock)); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			if err := os.Remove(run); err != nil {
				t.Fatal(err)
			}
			assertV2Intact(t, dir, store2, policy2)
		})
	}
}

func TestMigrateRefusedWhileLocked(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	store2 := readBytes(t, filepath.Join(dir, "store.enc"))
	policy2 := readBytes(t, filepath.Join(dir, v2PolicyFn))
	unlock, err := store.Lock(filepath.Join(dir, "store.enc"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	f := credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
	assertOneLine(t, f.errb.String())
	if !strings.Contains(f.errb.String(), "locked") {
		t.Fatalf("stderr %q", f.errb)
	}
	if len(f.prompts) != 0 {
		t.Fatalf("prompted %q before the lock", f.prompts)
	}
	unlock()
	assertV2Intact(t, dir, store2, policy2)
}

// swapHooks replaces the rename and link steps for one test; t.Cleanup
// restores them even when the test panics.
func swapHooks(t *testing.T, rename, link func(from, to string) error) {
	t.Helper()
	oldRename, oldLink := migrateRename, migrateLink
	t.Cleanup(func() { migrateRename, migrateLink = oldRename, oldLink })
	if rename != nil {
		migrateRename = rename
	}
	if link != nil {
		migrateLink = link
	}
}

// TestMigrateFailureAfterTempSave: the rename of the temporary store over
// store.enc fails after the copies were made; the v2 store and policy stay
// in place and usable, and no copy or temporary file is left.
func TestMigrateFailureAfterTempSave(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	store2 := readBytes(t, filepath.Join(dir, "store.enc"))
	policy2 := readBytes(t, filepath.Join(dir, v2PolicyFn))
	swapHooks(t, func(from, to string) error { return errors.New("injected rename failure") }, nil)
	f := fakeEnv(pass)
	if code := f.run(t, "migrate", "-dir", dir); code != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", code, f.errb)
	}
	assertOneLine(t, f.errb.String())
	assertV2Intact(t, dir, store2, policy2)
	assertNotExist(t, store.CounterPath(filepath.Join(dir, "store.enc.v3.tmp")))
	swapHooks(t, os.Rename, os.Link)
	// The v2 store is still migratable after the failure.
	credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
}

// TestMigrateLinkFallsBackToCopy: when hard links are not possible the
// copies are made byte by byte, with the same bytes and mode, and the
// output says so.
func TestMigrateLinkFallsBackToCopy(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	store2 := readBytes(t, filepath.Join(dir, "store.enc"))
	policy2 := readBytes(t, filepath.Join(dir, v2PolicyFn))
	swapHooks(t, nil, func(from, to string) error { return errors.New("cross-device link") })
	f := credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
	if !strings.Contains(f.errb.String(), "copied it instead") {
		t.Fatalf("stderr %q does not say the copy was made without a link", f.errb)
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "store.enc.v2")), store2) ||
		!bytes.Equal(readBytes(t, filepath.Join(dir, "policy.json.v2")), policy2) {
		t.Fatal("the byte copies differ from the originals")
	}
	assertMode(t, filepath.Join(dir, "store.enc.v2"))
	assertMode(t, filepath.Join(dir, "policy.json.v2"))
	for _, name := range []string{"store.enc.v2.tmp", "policy.json.v2.tmp"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left after the copy: %v", name, err)
		}
	}
}

func assertMode(t *testing.T, path string) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("%s has mode %v, want 0600", path, st.Mode().Perm())
	}
}

// TestMigrateAfterCrash: each case builds on disk what a crash leaves at one point of the
// migration, from a fresh v2 dir, and says whether a second run migrates
// (exit 0) or refuses (exit 1) and what the refusal says.
func TestMigrateAfterCrash(t *testing.T) {
	link := func(t *testing.T, dir, name string) {
		t.Helper()
		if err := os.Link(filepath.Join(dir, name), filepath.Join(dir, name+".v2")); err != nil {
			t.Fatal(err)
		}
	}
	// migrated runs a full migration in a copy of the dir, to get a real v3
	// store to put in place.
	migratedStore := func(t *testing.T) []byte {
		other := v2Dir(t, v2Policy)
		credenza(t, 0, []string{pass}, "migrate", "-dir", other)
		return readBytes(t, filepath.Join(other, "store.enc"))
	}
	cases := []struct {
		name  string
		build func(t *testing.T, dir string)
		code  int
		want  string // in stderr when code is 1
	}{
		{"links made, nothing renamed", func(t *testing.T, dir string) {
			link(t, dir, "store.enc")
			link(t, dir, v2PolicyFn)
		}, 0, ""},
		{"store link only", func(t *testing.T, dir string) { link(t, dir, "store.enc") }, 0, ""},
		{"temporary left over", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "store.enc.v3.tmp"), []byte("half"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 0, ""},
		{"renamed, policy not yet removed", func(t *testing.T, dir string) {
			link(t, dir, "store.enc")
			link(t, dir, v2PolicyFn)
			if err := os.WriteFile(filepath.Join(dir, "store.enc"), migratedStore(t), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 1, "remove it"},
		{"store.enc missing, copy and temporary left (earlier build)", func(t *testing.T, dir string) {
			link(t, dir, "store.enc")
			link(t, dir, v2PolicyFn)
			if err := os.Rename(filepath.Join(dir, "store.enc"), filepath.Join(dir, "store.enc.v3.tmp")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, v2PolicyFn)); err != nil {
				t.Fatal(err)
			}
		}, 1, "rename it to DIR/store.enc (the migration is then done"},
		{"policy moved, store not (earlier build)", func(t *testing.T, dir string) {
			if err := os.Rename(filepath.Join(dir, v2PolicyFn), filepath.Join(dir, "policy.json.v2")); err != nil {
				t.Fatal(err)
			}
		}, 1, "rename DIR/policy.json.v2 back"},
		{"store copy cut short (byte copy)", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "store.enc.v2.tmp"), []byte("half"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 1, "store.enc.v2.tmp is left from an interrupted copy"},
		{"policy copy cut short (byte copy)", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "policy.json.v2.tmp"), []byte("half"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 1, "policy.json.v2.tmp is left from an interrupted copy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := v2Dir(t, v2Policy)
			store2 := readBytes(t, filepath.Join(dir, "store.enc"))
			tc.build(t, dir)
			f := credenza(t, tc.code, []string{pass}, "migrate", "-dir", dir)
			if tc.code == 1 {
				assertOneLine(t, f.errb.String())
				if want := strings.ReplaceAll(tc.want, "DIR", dir); !strings.Contains(f.errb.String(), want) {
					t.Fatalf("stderr %q lacks %q", f.errb, want)
				}
				for _, bad := range []string{"credenza init", "move it away"} {
					if strings.Contains(f.errb.String(), bad) {
						t.Fatalf("stderr %q sends the owner to %q", f.errb, bad)
					}
				}
				return
			}
			// Migrated: v3 store, copies equal to the originals.
			if _, err := store.Load(filepath.Join(dir, "store.enc"), pass); err != nil {
				t.Fatalf("the store does not open as credenza 3: %v", err)
			}
			if !bytes.Equal(readBytes(t, filepath.Join(dir, "store.enc.v2")), store2) {
				t.Fatal("store.enc.v2 is not the credenza 2 store")
			}
			if _, err := os.Stat(filepath.Join(dir, v2PolicyFn)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("policy.json still in place: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "store.enc.v3.tmp")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary left: %v", err)
			}
		})
	}
}

// TestMigrateUnrelatedPolicyCopyRefused: a .v2 file that is not a copy of the
// current files is never replaced.
// TestMigratePolicyInOtherDir: with -policy in another directory the entry of
// the policy copy and the removal of the policy file are on that directory,
// so it is synced too, and before the rename that makes the store credenza 3.
func TestMigratePolicyInOtherDir(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	other := t.TempDir()
	custom := filepath.Join(other, "policy.json")
	if err := os.Rename(filepath.Join(dir, v2PolicyFn), custom); err != nil {
		t.Fatal(err)
	}
	var events []string
	oldSync := migrateSync
	t.Cleanup(func() { migrateSync = oldSync })
	migrateSync = func(d string) error {
		events = append(events, "sync "+d)
		return oldSync(d)
	}
	swapHooks(t, func(from, to string) error {
		events = append(events, "rename")
		return os.Rename(from, to)
	}, nil)
	credenza(t, 0, []string{pass}, "migrate", "-dir", dir, "-policy", custom)
	got := strings.Join(events, ",")
	for _, want := range []string{"sync " + dir + ",sync " + other + ",rename", "rename,sync " + dir} {
		if !strings.Contains(got, want) {
			t.Fatalf("events %q lack %q", got, want)
		}
	}
	if !strings.HasSuffix(got, "sync "+other) {
		t.Fatalf("events %q: the removal of the policy is not synced last", got)
	}
}

func TestMigrateUnrelatedPolicyCopyRefused(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	if err := os.WriteFile(filepath.Join(dir, "policy.json.v2"), []byte("older"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
	if !strings.Contains(f.errb.String(), "policy.json.v2 already exists") {
		t.Fatalf("stderr %q", f.errb)
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "policy.json.v2")), []byte("older")) {
		t.Fatal("the older copy was replaced")
	}
}

func TestMigrateTokenPrefixNote(t *testing.T) {
	dir := v2Dir(t, v2Policy) // one of the two grants has no token_prefix
	f := credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
	n := 0
	for _, l := range strings.Split(f.out.String(), "\n") {
		if strings.HasPrefix(l, "note:") && strings.Contains(l, "fbt_") && strings.Contains(l, "crz_") && strings.Contains(l, "1 grant") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("stdout %q: want one token_prefix note", f.out)
	}
	dir = v2Dir(t, strings.Replace(v2Policy, `"ttl":"1h",`, `"ttl":"1h","token_prefix":"ot-",`, 1))
	f = credenza(t, 0, []string{pass}, "migrate", "-dir", dir)
	if strings.Contains(f.out.String(), "note:") {
		t.Fatalf("stdout %q has a note though every grant has a prefix", f.out)
	}
}

func TestMigratePolicyProblems(t *testing.T) {
	cases := []struct {
		name, policy, want string
	}{
		{"unknown secret", strings.Replace(v2Policy, `"secret":"example-app","ttl":"8h"`, `"secret":"absent","ttl":"8h"`, 1), "absent"},
		{"bad version", strings.Replace(v2Policy, `"version":1`, `"version":2`, 1), "version"},
		{"bad project name", strings.Replace(v2Policy, `example/app`, `-bad name`, 1), "scope name"},
		{"unknown member", strings.Replace(v2Policy, `"version":1`, `"version":1,"clients":[]`, 1), "policy"},
		{"not json", `not json`, "policy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := v2Dir(t, tc.policy)
			store2 := readBytes(t, filepath.Join(dir, "store.enc"))
			policy2 := readBytes(t, filepath.Join(dir, v2PolicyFn))
			f := credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
			assertOneLine(t, f.errb.String())
			if !strings.Contains(f.errb.String(), tc.want) {
				t.Fatalf("stderr %q lacks %q", f.errb, tc.want)
			}
			assertV2Intact(t, dir, store2, policy2)
		})
	}
}

func TestMigrateMissingPolicy(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	if err := os.Remove(filepath.Join(dir, v2PolicyFn)); err != nil {
		t.Fatal(err)
	}
	f := credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
	assertOneLine(t, f.errb.String())
	if !strings.Contains(f.errb.String(), "policy") {
		t.Fatalf("stderr %q", f.errb)
	}
	if len(f.prompts) != 0 {
		t.Fatalf("prompted %q with no policy to read", f.prompts)
	}
}

func TestMigratePolicyFlag(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	custom := filepath.Join(dir, "elsewhere.json")
	if err := os.Rename(filepath.Join(dir, v2PolicyFn), custom); err != nil {
		t.Fatal(err)
	}
	credenza(t, 0, []string{pass}, "migrate", "-dir", dir, "-policy", custom)
	if _, err := os.Stat(custom + ".v2"); err != nil {
		t.Fatalf("the policy copy is not next to the policy file: %v", err)
	}
}

func TestMigrateRefusesExistingCopies(t *testing.T) {
	dir := v2Dir(t, v2Policy)
	if err := os.WriteFile(filepath.Join(dir, "store.enc.v2"), []byte("older copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	store2 := readBytes(t, filepath.Join(dir, "store.enc"))
	f := credenza(t, 1, []string{pass}, "migrate", "-dir", dir)
	assertOneLine(t, f.errb.String())
	if !strings.Contains(f.errb.String(), "already exists") {
		t.Fatalf("stderr %q", f.errb)
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "store.enc.v2")), []byte("older copy")) {
		t.Fatal("the older copy was overwritten")
	}
	if !bytes.Equal(readBytes(t, filepath.Join(dir, "store.enc")), store2) {
		t.Fatal("store.enc changed")
	}
}

func TestMigrateUsage(t *testing.T) {
	f := credenza(t, 2, nil, "migrate", "-dir", t.TempDir(), "extra")
	assertOneLine(t, f.errb.String())
	credenza(t, 2, nil, "migrate", "-bogus")
}
