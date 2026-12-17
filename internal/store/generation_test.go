// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
)

// writerData has two clients that may write under prefixes; edit changes
// their records before the data is returned.
func writerData(edit func(a, b *client.Client)) *Data {
	d := sampleData()
	d.Generation = 1
	a := client.Client{
		Key: testKey, Perms: []client.Perm{client.Scopes, client.Hosts},
		ScopePrefix: "pool/", HostPrefix: "pool-", CreatedBy: "owner",
	}
	b := client.Client{
		Key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", Perms: []client.Perm{client.Scopes, client.Hosts},
		ScopePrefix: "team/", HostPrefix: "team-", CreatedBy: "owner",
	}
	edit(&a, &b)
	d.Clients["writer-a"] = a
	d.Clients["writer-b"] = b
	d.Writers = map[string]Writer{"laptop": {Epoch: 1}, "writer-a": {Epoch: 1}, "writer-b": {Epoch: 1}}
	return d
}

// sealVersion seals d as JSON with its version member replaced, the way
// a store written by another credenza version looks.
func sealVersion(t *testing.T, d *Data, version int) []byte {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["version"] = version
	if version < 4 {
		delete(m, "generation")
		delete(m, "writers")
	}
	plain, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := sealPlain(plain, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestOlderBinaryCannotOpenVersion4(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	blob, err := Seal(d, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := open(blob, magic, formatVersion, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	var head struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(plain, &head); err != nil {
		t.Fatal(err)
	}
	// A credenza 3.0 binary opens data version 3 only, so it refuses this.
	if head.Version != 4 {
		t.Fatalf("sealed data version %d, want 4", head.Version)
	}
	// The same rule holds one version up: this binary refuses a newer store.
	if _, err := Open(sealVersion(t, d, 5), "right passphrase"); err == nil || !strings.Contains(err.Error(), "unsupported store data version 5") {
		t.Fatalf("Open of data version 5: %v, want unsupported", err)
	}
}

func TestMigrateVersion3SetsGenerationAndWriters(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	got, err := Open(sealVersion(t, d, 3), "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 4 {
		t.Fatalf("version %d after migration, want 4", got.Version)
	}
	if got.Generation != 1 {
		t.Fatalf("generation %d of a migrated store with objects, want 1", got.Generation)
	}
	for _, name := range []string{"laptop", "writer-a", "writer-b"} {
		// An upgrade and a restored old copy look the same: no writer keeps
		// its authority until the owner replaces its key.
		if w := got.Writers[name]; w.Epoch != 1 || !w.Reauth {
			t.Fatalf("writer %s = %+v after migration, want epoch 1 marked for reauthorization", name, w)
		}
	}

	empty := &Data{Version: 4, Secrets: map[string]Secret{}, Scopes: map[string]policy.Scope{}, Clients: map[string]client.Client{}}
	got, err = Open(sealVersion(t, empty, 3), "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != 0 {
		t.Fatalf("generation %d of a migrated empty store, want 0", got.Generation)
	}
}

func TestGenerationZeroRequiresEmptyStore(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	d.Generation = 0
	if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "generation 0") {
		t.Fatalf("Validate of generation 0 with scopes and clients: %v, want error", err)
	}
	empty := &Data{Version: 4, Secrets: map[string]Secret{}, Scopes: map[string]policy.Scope{}, Clients: map[string]client.Client{}}
	if err := empty.Validate(); err != nil {
		t.Fatalf("Validate of an empty store at generation 0: %v", err)
	}
}

func TestOverlappingClientPrefixesRejected(t *testing.T) {
	cases := []struct {
		name string
		edit func(a, b *client.Client)
		want string
	}{
		{"scope prefix inside another", func(a, b *client.Client) { b.ScopePrefix = "pool/x/" }, "scope prefix"},
		{"same scope prefix", func(a, b *client.Client) { b.ScopePrefix = "pool/" }, "scope prefix"},
		{"scope prefix without separator", func(a, b *client.Client) { a.ScopePrefix = "pool"; b.ScopePrefix = "pool2/" }, "scope prefix"},
		{"host prefix inside another", func(a, b *client.Client) { b.HostPrefix = "pool-1" }, "host prefix"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := writerData(c.edit)
			err := d.Validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Validate: %v, want an overlapping %s", err, c.want)
			}
			if !strings.Contains(err.Error(), "writer-a") || !strings.Contains(err.Error(), "writer-b") {
				t.Fatalf("error %q does not name both clients", err)
			}
		})
	}
}

func TestOverlapIsCheckedAcrossClients(t *testing.T) {
	// The two namespaces are separate: a scope prefix and a host prefix
	// may share text, on one client or across two.
	d := writerData(func(a, b *client.Client) {
		a.ScopePrefix, a.HostPrefix = "pool", "pool"
		b.ScopePrefix, b.HostPrefix = "team/", "pool/"
	})
	b := d.Clients["writer-b"]
	b.HostPrefix = "team-"
	b.ScopePrefix = "poo"
	d.Clients["writer-b"] = b
	if err := d.Validate(); err == nil {
		t.Fatal("Validate accepted scope prefixes pool and poo on two clients")
	}
	d = writerData(func(a, b *client.Client) {
		a.ScopePrefix, a.HostPrefix = "pool", "pool"
		b.ScopePrefix, b.HostPrefix = "team", "teams-"
	})
	b = d.Clients["writer-b"]
	b.HostPrefix = "team-"
	d.Clients["writer-b"] = b
	if err := d.Validate(); err != nil {
		t.Fatalf("Validate of disjoint prefixes, one client with equal scope and host prefixes: %v", err)
	}
	// One client alone never overlaps itself.
	d = writerData(func(a, b *client.Client) {})
	b = d.Clients["writer-b"]
	b.ScopePrefix, b.HostPrefix = "", ""
	b.Perms = nil
	d.Clients["writer-b"] = b
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPreC2OverlappingStorePreflight(t *testing.T) {
	d := writerData(func(a, b *client.Client) { b.ScopePrefix = "pool/x/" })
	_, err := Open(sealVersion(t, d, 3), "right passphrase")
	if !errors.Is(err, ErrPreflight) {
		t.Fatalf("Open of a version 3 store with overlapping prefixes: %v, want ErrPreflight", err)
	}
	for _, want := range []string{"writer-a", "writer-b", "before upgrading"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("preflight error %q lacks %q", err, want)
		}
	}
}

func TestValidateWriters(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	d.Writers["gone"] = Writer{Epoch: 1}
	if err := d.Validate(); err == nil {
		t.Fatal("Validate accepted a writer that is not a client")
	}
	d = writerData(func(a, b *client.Client) {})
	d.Writers["writer-a"] = Writer{}
	if err := d.Validate(); err == nil {
		t.Fatal("Validate accepted writer epoch 0")
	}
}

func TestDependencyHash(t *testing.T) {
	base := writerData(func(a, b *client.Client) {})
	same := func(edit func(d *Data)) bool {
		d := base.Clone()
		edit(d)
		return d.DependencyHash() == base.DependencyHash()
	}
	if !same(func(d *Data) {}) {
		t.Fatal("hash of a clone differs")
	}
	if !same(func(d *Data) {
		s := d.Secrets["example"]
		s.Value = "EXAMPLE-NOT-A-SECRET-9"
		d.Secrets["example"] = s
	}) {
		t.Fatal("a secret value is in the dependency set")
	}
	if !same(func(d *Data) { d.Profiles = map[string]policy.Profile{"x": {}} }) {
		t.Fatal("profiles are in the dependency set")
	}
	if !same(func(d *Data) {
		c := d.Clients["laptop"]
		c.ProxySecret = "changed"
		d.Clients["laptop"] = c
	}) {
		t.Fatal("a proxy secret is in the dependency set")
	}
	if !same(func(d *Data) { d.Writers["writer-a"] = Writer{Epoch: 1, Reauth: true} }) {
		t.Fatal("the reauthorization mark is in the dependency set")
	}
	if same(func(d *Data) {
		s := d.Secrets["example"]
		s.Hosts = []string{"api.example.com", "uploads.example.com"}
		d.Secrets["example"] = s
	}) {
		t.Fatal("secret hosts are not in the dependency set")
	}
	if same(func(d *Data) { delete(d.Scopes, "laptop-dev") }) {
		t.Fatal("scopes are not in the dependency set")
	}
	if same(func(d *Data) { delete(d.Clients, "writer-b") }) {
		t.Fatal("clients are not in the dependency set")
	}
	if same(func(d *Data) { d.Writers["writer-a"] = Writer{Epoch: 2} }) {
		t.Fatal("writer epochs are not in the dependency set")
	}
	if same(func(d *Data) { d.Retired = map[string]bool{"laptop-dev": true} }) {
		t.Fatal("retired scopes are not in the dependency set")
	}
}

// routedData is writerData with the stored profile example-profile, with
// agent refresh, and the renewable secret example-refresh on it.
func routedData() *Data {
	d := writerData(func(a, b *client.Client) {})
	d.Profiles = map[string]policy.Profile{"example-profile": {
		TokenURL: "https://auth.example.com/oauth/token", ClientID: "example-client", Encoding: "form",
		Scheme: "Bearer", Lifetime: []string{"expires_in"}, AgentRefresh: "stub", AgentRefreshPath: "/oauth/token",
	}}
	d.Secrets["example-refresh"] = Secret{
		Type: TypeRefresh, RefreshToken: "EXAMPLE-NOT-A-SECRET-REFRESH", Profile: "example-profile",
		Binding: policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"},
	}
	return d
}

func TestDependencyHashCoversRouting(t *testing.T) {
	base := routedData()
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	same := func(edit func(pr *policy.Profile)) bool {
		d := base.Clone()
		pr := d.Profiles["example-profile"]
		edit(&pr)
		d.Profiles["example-profile"] = pr
		return d.DependencyHash() == base.DependencyHash()
	}
	for what, edit := range map[string]func(pr *policy.Profile){
		"agent_refresh":      func(pr *policy.Profile) { pr.AgentRefresh = "deny" },
		"token_url":          func(pr *policy.Profile) { pr.TokenURL = "https://login.example.com/oauth/token" },
		"agent_refresh_path": func(pr *policy.Profile) { pr.AgentRefreshPath = "/oauth/v2/token" },
		"no agent refresh":   func(pr *policy.Profile) { pr.AgentRefresh, pr.AgentRefreshPath = "", "" },
	} {
		if same(edit) {
			t.Errorf("a change of %s is not in the dependency set", what)
		}
	}
	for what, edit := range map[string]func(pr *policy.Profile){
		"client_id": func(pr *policy.Profile) { pr.ClientID = "other-client" },
		"extra":     func(pr *policy.Profile) { pr.Extra = map[string]string{"audience": "EXAMPLE-NOT-A-SECRET-EXTRA"} },
		"lifetime":  func(pr *policy.Profile) { pr.Lifetime = []string{"1h"} },
		"margin":    func(pr *policy.Profile) { pr.MarginText = "10m" },
		"scheme":    func(pr *policy.Profile) { pr.Scheme = "Token" },
		"encoding":  func(pr *policy.Profile) { pr.Encoding = "json" },
	} {
		if !same(edit) {
			t.Errorf("a change of %s, outside the routing, is in the dependency set", what)
		}
	}
	want := &Routing{AgentRefresh: "stub", TokenURL: "https://auth.example.com/oauth/token", AgentRefreshPath: "/oauth/token"}
	if got := base.Routing(base.Secrets["example-refresh"]); got == nil || *got != *want {
		t.Fatalf("Routing = %+v, want %+v", got, want)
	}
	if got := base.Routing(base.Secrets["example"]); got != nil {
		t.Fatalf("Routing of a static secret = %+v", got)
	}
}

func TestScopeHashIsStable(t *testing.T) {
	d := sampleData()
	sc := d.Scopes["laptop-dev"]
	h := ScopeHash(sc)
	if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
		t.Fatalf("ScopeHash = %q, want 64 lowercase hex", h)
	}
	if ScopeHash(cloneScope(sc)) != h {
		t.Fatal("ScopeHash of a copy differs")
	}
	sc.Grants[0].Allow[0].Paths = []string{"/other/"}
	if ScopeHash(sc) == h {
		t.Fatal("ScopeHash ignores a path change")
	}
}

func TestSealWithBackupMarksWriters(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	main, backup, err := SealWithBackup(d, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(main, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	for name, w := range got.Writers {
		if w.Reauth {
			t.Fatalf("store copy marks writer %s for reauthorization", name)
		}
	}
	restored, err := Open(backup, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	for name, w := range restored.Writers {
		if !w.Reauth || w.Epoch != d.Writers[name].Epoch {
			t.Fatalf("backup writer %s = %+v, want marked with epoch %d", name, w, d.Writers[name].Epoch)
		}
	}
	if d.Writers["writer-a"].Reauth {
		t.Fatal("SealWithBackup changed its input")
	}
}

func TestRetiredScopes(t *testing.T) {
	d := writerData(func(a, b *client.Client) {})
	d.Retired = map[string]bool{"laptop-dev": true}
	blob, err := Seal(d, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(blob, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Retired["laptop-dev"] {
		t.Fatalf("retired scopes %v after a round trip, want laptop-dev", got.Retired)
	}
	c := d.Clone()
	delete(c.Retired, "laptop-dev")
	if !d.Retired["laptop-dev"] {
		t.Fatal("a clone shares the retired scopes")
	}
	d.Retired["gone"] = true
	if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("Validate of a retired scope that does not exist: %v, want an error", err)
	}
}

// TestWriteFileDirSync: a directory sync that fails after the rename is
// told apart from a file that was not replaced.
func TestWriteFileDirSync(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "store.enc")
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	write := func(mode os.FileMode, content string) error {
		t.Helper()
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		err := WriteFile(path, []byte(content))
		if cerr := os.Chmod(dir, 0o700); cerr != nil {
			t.Fatal(cerr)
		}
		return err
	}
	if err := write(0o700, "one"); err != nil {
		t.Fatal(err)
	}
	if err := write(0o500, "two"); err == nil || errors.Is(err, ErrNotSynced) {
		t.Fatalf("WriteFile in a read-only directory: %v, want an error that is not ErrNotSynced", err)
	}
	if err := write(0o300, "three"); !errors.Is(err, ErrNotSynced) {
		t.Fatalf("WriteFile with a failing directory sync: %v, want ErrNotSynced", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "three" {
		t.Fatalf("file holds %q (%v), want three", got, err)
	}
}
