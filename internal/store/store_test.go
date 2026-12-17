// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
)

func TestMain(m *testing.M) {
	DefaultIterations = MinIterations
	os.Exit(m.Run())
}

const testKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func sampleData() *Data {
	return &Data{
		Version:    4,
		Generation: 1,
		Identity:   &Identity{KeyPEM: "EXAMPLE-NOT-A-KEY-1"},
		CA:         &CA{CertPEM: "-----BEGIN CERTIFICATE-----\n", KeyPEM: "EXAMPLE-NOT-A-KEY-2"},
		ProxyCA:    &CA{CertPEM: "-----BEGIN CERTIFICATE-----\n", KeyPEM: "EXAMPLE-NOT-A-KEY-3"},
		Secrets: map[string]Secret{
			"example": {
				Value:   "EXAMPLE-NOT-A-SECRET-1",
				Binding: policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization", DenyPaths: []string{"/admin/"}},
			},
		},
		Scopes: map[string]policy.Scope{
			"laptop-dev": {Grants: []policy.Grant{{
				Env:     "EXAMPLE_TOKEN",
				Secret:  "example",
				TTLText: "1h",
				TTL:     time.Hour,
				Allow:   []policy.Rule{{Host: "api.example.com", Methods: []string{"GET"}, Paths: []string{"/repos/"}}},
			}}},
		},
		Clients: map[string]client.Client{
			"laptop": {
				Key:          testKey,
				Perms:        []client.Perm{client.Mint},
				From:         []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
				Mint:         []string{"laptop-dev"},
				DefaultScope: "laptop-dev",
				CreatedBy:    "owner",
			},
		},
	}
}

func TestSealOpenV3RoundTrip(t *testing.T) {
	want := sampleData()
	blob, err := Seal(want, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(blob, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestOpenWrongPassphrase(t *testing.T) {
	blob, err := Seal(&Data{Version: 4, Secrets: map[string]Secret{"gh": {Value: "CANARY-VALUE"}}}, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(blob, "wrong passphrase")
	if !errors.Is(err, ErrWrongPassphrase) {
		t.Fatal(err)
	}
	if strings.Contains(err.Error(), "CANARY-VALUE") {
		t.Fatal("secret in error")
	}
}

func TestOpenTampered(t *testing.T) {
	blob, err := Seal(sampleData(), "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(off int) []byte {
		b := bytes.Clone(blob)
		b[off] ^= 0x01
		return b
	}
	tests := []struct {
		name      string
		blob      []byte
		wrongPass bool
		errSubstr string
	}{
		{"magic", flip(0), false, "not a credenza store"},
		{"version", flip(4), false, "format version"},
		{"iterations", flip(8), true, ""},
		{"salt", flip(9), true, ""},
		{"nonce", flip(25), true, ""},
		{"ciphertext", flip(37), true, ""},
		{"tag", flip(len(blob) - 1), true, ""},
		{"truncated 36", blob[:36], false, "too short"},
		{"truncated 52", blob[:52], false, "too short"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Open(tt.blob, "right passphrase")
			if err == nil {
				t.Fatal("tampered blob opened")
			}
			if got := errors.Is(err, ErrWrongPassphrase); got != tt.wrongPass {
				t.Fatalf("errors.Is(ErrWrongPassphrase) = %v, want %v: %v", got, tt.wrongPass, err)
			}
			if !strings.Contains(err.Error(), tt.errSubstr) {
				t.Fatalf("error %q does not contain %q", err, tt.errSubstr)
			}
		})
	}
}

// sealRaw encrypts plain as Seal would, so Open can be fed contents that
// Seal itself refuses to produce.
func sealRaw(t *testing.T, plain []byte) []byte {
	t.Helper()
	header := make([]byte, headerSize)
	copy(header, magic)
	header[4] = formatVersion
	binary.BigEndian.PutUint32(header[5:9], MinIterations)
	aead, err := newAEAD("right passphrase", header[9:25], MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(bytes.Clone(header), header[25:37], plain, header)
}

func TestOpenDataContents(t *testing.T) {
	tests := []struct {
		name      string
		plain     string
		errSubstr string
	}{
		{"data version 1", `{"version":1,"secrets":{}}`, "data version 1"},
		{"invalid json", `{"version":3,"secrets":{"gh":{"value":CANARY-VALUE}}}`, "cannot decode"},
		{"null maps", `{"version":3,"secrets":null,"scopes":null,"clients":null}`, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := Open(sealRaw(t, []byte(tt.plain)), "right passphrase")
			if tt.errSubstr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if d.Secrets == nil || len(d.Secrets) != 0 || d.Scopes == nil || len(d.Scopes) != 0 || d.Clients == nil || len(d.Clients) != 0 {
					t.Fatalf("maps = %#v %#v %#v, want empty maps", d.Secrets, d.Scopes, d.Clients)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.errSubstr) {
				t.Fatalf("got %v, want an error containing %q", err, tt.errSubstr)
			}
			if strings.Contains(err.Error(), "CANARY") {
				t.Fatal("plaintext in error")
			}
		})
	}
}

func TestSealRejects(t *testing.T) {
	tests := []struct {
		name      string
		d         *Data
		iter      int
		errSubstr string
	}{
		{"nil data", nil, MinIterations, "nil"},
		{"version 0", &Data{}, MinIterations, "version 4"},
		{"iterations below min", sampleData(), MinIterations - 1, "iterations"},
		{"iterations above max", sampleData(), MaxIterations + 1, "iterations"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Seal(tt.d, "right passphrase", tt.iter)
			if err == nil || !strings.Contains(err.Error(), tt.errSubstr) {
				t.Fatalf("got %v, want an error containing %q", err, tt.errSubstr)
			}
		})
	}
}

func TestSaveFailureLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.enc")
	// A non-empty directory at path makes the final rename fail.
	if err := os.MkdirAll(filepath.Join(path, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, sampleData(), "right passphrase"); err == nil {
		t.Fatal("Save over a non-empty directory succeeded")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "store.enc" {
		t.Fatalf("dir holds %d entries, want only store.enc", len(entries))
	}
}

func TestOpenIterationBounds(t *testing.T) {
	blob, err := Seal(sampleData(), "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		iter uint32
	}{
		{"below min", MinIterations - 1},
		{"above max", MaxIterations + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := bytes.Clone(blob)
			binary.BigEndian.PutUint32(b[5:9], tt.iter)
			_, err := Open(b, "right passphrase")
			if err == nil || !strings.Contains(err.Error(), "iterations") {
				t.Fatalf("got %v, want an iterations error", err)
			}
			if errors.Is(err, ErrWrongPassphrase) {
				t.Fatal("bound check ran after PBKDF2")
			}
		})
	}
}

func TestSaveAtomicAndMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.enc")
	first := &Data{Version: 4, Secrets: map[string]Secret{"a": {Value: "EXAMPLE-NOT-A-SECRET-2", Binding: policy.Binding{Header: "Authorization"}}}, Scopes: map[string]policy.Scope{}, Clients: map[string]client.Client{}}
	second := sampleData()
	for _, d := range []*Data{first, second} {
		if err := Save(path, d, "right passphrase"); err != nil {
			t.Fatal(err)
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Fatalf("mode %o, want 600", mode)
	}
	got, err := Load(path, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, second) {
		t.Fatalf("got %+v, want %+v", got, second)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The store and its restore counter; no temporary file is left.
	if len(entries) != 2 || entries[0].Name() != "store.enc" || entries[1].Name() != "store.enc.counter" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("dir holds %v, want only store.enc and store.enc.counter", names)
	}
}

func TestLoadMissing(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "store.enc"), "right passphrase")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v, want fs.ErrNotExist", err)
	}
}

func TestSaveNewSaltEachTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.enc")
	var headers [][]byte
	for range 2 {
		if err := Save(path, sampleData(), "right passphrase"); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		headers = append(headers, b[9:37])
	}
	if bytes.Equal(headers[0], headers[1]) {
		t.Fatal("salt and nonce reused across saves")
	}
}

func TestLockExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.enc")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(path); !errors.Is(err, ErrLocked) || !strings.Contains(err.Error(), path) {
		t.Fatalf("second Lock while the first is held: %v, want ErrLocked naming the store", err)
	}
	unlock()
	unlock2, err := Lock(path)
	if err != nil {
		t.Fatalf("Lock after unlock: %v", err)
	}
	unlock2()
}

func TestValidSecretName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"github-app", true},
		{"claude.oauth_1", true},
		{"", false},
		{"Gh", false},
		{"-x", false},
		{strings.Repeat("a", 64), true},
		{strings.Repeat("a", 65), false},
		{"a/b", false},
	}
	for _, tt := range tests {
		if got := ValidSecretName(tt.name); got != tt.want {
			t.Errorf("ValidSecretName(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestOpenLegacyMagic(t *testing.T) {
	blob := append([]byte("FBST"), make([]byte, headerSize+tagSize)...)
	_, err := Open(blob, "right passphrase")
	if !errors.Is(err, ErrLegacy) {
		t.Fatalf("got %v, want ErrLegacy", err)
	}
	if err.Error() != "store is from credenza 2; run credenza migrate" {
		t.Fatalf("message %q", err)
	}
	if _, err := Open([]byte("FBST"), "right passphrase"); !errors.Is(err, ErrLegacy) {
		t.Fatalf("short legacy blob: got %v, want ErrLegacy", err)
	}
}

func TestValidateAcceptsSample(t *testing.T) {
	if err := sampleData().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejectsDanglingRefs(t *testing.T) {
	tests := []struct {
		name      string
		edit      func(d *Data)
		errSubstr string
	}{
		{"mint", func(d *Data) { c := d.Clients["laptop"]; c.Mint = []string{"nope"}; d.Clients["laptop"] = c }, `scope "nope"`},
		{"default scope", func(d *Data) { c := d.Clients["laptop"]; c.DefaultScope = "nope"; d.Clients["laptop"] = c }, `scope "nope"`},
		{"scope secrets", func(d *Data) {
			c := d.Clients["laptop"]
			c.Perms = append(c.Perms, client.Scopes)
			c.ScopeSecrets = []string{"nope"}
			d.Clients["laptop"] = c
		}, `secret "nope"`},
		{"accept", func(d *Data) { c := d.Clients["laptop"]; c.Accept = []string{"worker-1"}; d.Clients["laptop"] = c }, `client "worker-1"`},
		{"scope secret", func(d *Data) { delete(d.Secrets, "example") }, `secret "example" does not exist`},
		{"secret name", func(d *Data) { d.Secrets["Bad"] = Secret{Value: "x", Binding: policy.Binding{Header: "Authorization"}} }, `secret name "Bad"`},
		{"secret binding", func(d *Data) { d.Secrets["other"] = Secret{Value: "x"} }, "header"},
		{"scope name", func(d *Data) { d.Scopes["/bad"] = d.Scopes["laptop-dev"] }, `scope name "/bad"`},
		{"client name", func(d *Data) { d.Clients["owner"] = client.Client{} }, `client name "owner"`},
		{"client record", func(d *Data) { c := d.Clients["laptop"]; c.Direct = true; d.Clients["laptop"] = c }, "direct"},
		{"version", func(d *Data) { d.Version = 1 }, "version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := sampleData()
			tt.edit(d)
			err := d.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.errSubstr) {
				t.Fatalf("got %v, want an error containing %q", err, tt.errSubstr)
			}
		})
	}
}

func TestCloneIsDeep(t *testing.T) {
	d := sampleData()
	c := d.Clone()
	if !reflect.DeepEqual(c, d) {
		t.Fatalf("clone differs: %+v", c)
	}
	c.Identity.KeyPEM = "changed"
	c.CA.KeyPEM = "changed"
	c.ProxyCA.KeyPEM = "changed"
	s := c.Secrets["example"]
	s.Hosts[0] = "changed.example.com"
	s.DenyPaths[0] = "/changed/"
	c.Scopes["laptop-dev"].Grants[0].Allow[0].Paths[0] = "/changed/"
	c.Scopes["laptop-dev"].Grants[0].Allow[0].Methods[0] = "PUT"
	cl := c.Clients["laptop"]
	cl.Mint[0] = "changed"
	cl.Perms[0] = client.Proxy
	cl.From[0] = netip.MustParsePrefix("198.51.100.0/24")
	c.Secrets["new"] = Secret{}
	if !reflect.DeepEqual(d, sampleData()) {
		t.Fatalf("original changed through the clone: %+v", d)
	}
	if (*Data)(nil).Clone() != nil {
		t.Fatal("nil clone is not nil")
	}
}

func TestOpenFillsTTL(t *testing.T) {
	d := sampleData()
	g := &d.Scopes["laptop-dev"].Grants[0]
	g.TTLText = "90m"
	g.TTL = 0
	blob, err := Seal(d, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(blob, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if ttl := got.Scopes["laptop-dev"].Grants[0].TTL; ttl != 90*time.Minute {
		t.Fatalf("TTL after Open = %v, want 1h30m", ttl)
	}
}

func TestOpenRejectsInvalidData(t *testing.T) {
	d := sampleData()
	c := d.Clients["laptop"]
	c.Mint = []string{"nope"}
	d.Clients["laptop"] = c
	blob, err := Seal(d, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(blob, "right passphrase")
	if err == nil || !strings.Contains(err.Error(), `scope "nope"`) {
		t.Fatalf("got %v, want a validation error naming scope \"nope\"", err)
	}
	if strings.Contains(err.Error(), "EXAMPLE-NOT-A-SECRET") {
		t.Fatal("secret value in error")
	}
}

// refreshData is sampleData plus a renewable secret that uses a stored
// profile and one that uses the built-in chatgpt-codex profile.
func refreshData() *Data {
	d := sampleData()
	d.Profiles = map[string]policy.Profile{
		"example-oauth": {
			TokenURL:   "https://auth.example.com/oauth/token",
			ClientID:   "example-client",
			Encoding:   "form",
			Extra:      map[string]string{"audience": "example"},
			Scheme:     "Bearer",
			Lifetime:   []string{"expires_in", "1h"},
			MarginText: "2m",
			Meta:       []string{"tenant"},
		},
	}
	d.Secrets["example-refresh"] = Secret{
		Type:         TypeRefresh,
		RefreshToken: "EXAMPLE-REFRESH-1",
		Profile:      "example-oauth",
		Meta:         map[string]string{"tenant": "example"},
		Binding:      policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"},
	}
	d.Secrets["example-codex"] = Secret{
		Type:         TypeRefresh,
		RefreshToken: "EXAMPLE-REFRESH-2",
		Profile:      "chatgpt-codex",
		Meta:         map[string]string{"account_id": "acct-example-1"},
		Binding:      policy.Binding{Hosts: []string{"example.com"}, Header: "Authorization"},
	}
	return d
}

func TestSealOpenRefreshSecret(t *testing.T) {
	want := refreshData()
	if err := want.Validate(); err != nil {
		t.Fatal(err)
	}
	blob, err := Seal(want, "right passphrase", MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(blob, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if !got.Secrets["example-refresh"].Renewable() {
		t.Fatal("renewable secret not Renewable after Open")
	}
}

func TestValidateRefreshSecret(t *testing.T) {
	edit := func(f func(s *Secret)) func(d *Data) {
		return func(d *Data) {
			s := d.Secrets["example-codex"]
			f(&s)
			d.Secrets["example-codex"] = s
		}
	}
	tests := []struct {
		name      string
		edit      func(d *Data)
		errSubstr string
	}{
		{"no refresh token", edit(func(s *Secret) { s.RefreshToken = "" }), "refresh_token"},
		{"value", edit(func(s *Secret) { s.Value = "EXAMPLE-NOT-A-SECRET" }), "value"},
		{"header", edit(func(s *Secret) { s.Header = "X-Api-Key" }), "Authorization"},
		{"profile", edit(func(s *Secret) { s.Profile = "nope" }), `secret "example-codex": profile "nope" does not exist`},
		{"no meta", edit(func(s *Secret) { s.Meta = nil }), `secret "example-codex": meta "account_id" is required by profile "chatgpt-codex"`},
		{"bad meta", edit(func(s *Secret) { s.Meta["Bad"] = "x" }), "meta"},
		{"type", edit(func(s *Secret) { s.Type = "oauth" }), "type"},
		{"stored profile meta", func(d *Data) {
			s := d.Secrets["example-refresh"]
			s.Meta = map[string]string{"other": "x"}
			d.Secrets["example-refresh"] = s
		}, `meta "tenant" is required by profile "example-oauth"`},
		{"invalid stored profile", func(d *Data) {
			p := d.Profiles["example-oauth"]
			p.Encoding = "xml"
			d.Profiles["example-oauth"] = p
		}, `profile "example-oauth"`},
		{"profile name", func(d *Data) { d.Profiles["Bad"] = d.Profiles["example-oauth"] }, `profile name "Bad"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := refreshData()
			tt.edit(d)
			err := d.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.errSubstr) {
				t.Fatalf("got %v, want an error containing %q", err, tt.errSubstr)
			}
			if strings.Contains(err.Error(), "EXAMPLE-REFRESH") {
				t.Fatal("refresh token in error")
			}
		})
	}
}

func TestValidateStaticRejectsRefreshFields(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(s *Secret)
	}{
		{"refresh token", func(s *Secret) { s.RefreshToken = "EXAMPLE-REFRESH-1" }},
		{"profile", func(s *Secret) { s.Profile = "chatgpt-codex" }},
		{"meta", func(s *Secret) { s.Meta = map[string]string{"account_id": "acct-example-1"} }},
	} {
		for _, typ := range []string{"", TypeStatic} {
			t.Run(tc.name+"/"+typ, func(t *testing.T) {
				d := sampleData()
				s := d.Secrets["example"]
				s.Type = typ
				tc.edit(&s)
				d.Secrets["example"] = s
				if err := d.Validate(); err == nil {
					t.Fatal("static secret with refresh fields validated")
				}
			})
		}
	}
}

func TestValidateBuiltinProfileNameReserved(t *testing.T) {
	d := refreshData()
	d.Profiles["chatgpt-codex"] = d.Profiles["example-oauth"]
	err := d.Validate()
	if err == nil || !strings.Contains(err.Error(), `"chatgpt-codex"`) {
		t.Fatalf("got %v, want an error naming the built-in profile", err)
	}
}

func TestEmptyTypeIsStatic(t *testing.T) {
	s := Secret{Value: "EXAMPLE-NOT-A-SECRET", Binding: policy.Binding{Header: "Authorization"}}
	d := &Data{Version: 4, Secrets: map[string]Secret{"example": s}}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if s.Renewable() {
		t.Fatal("empty type is renewable")
	}
	s.Type = TypeStatic
	if s.Renewable() {
		t.Fatal("static type is renewable")
	}
}

func TestProfileOf(t *testing.T) {
	d := refreshData()
	if p, ok := d.ProfileOf("chatgpt-codex"); !ok || p.TokenHost() != "auth.openai.com" {
		t.Fatalf("ProfileOf(chatgpt-codex) = %+v, %v", p, ok)
	}
	if p, ok := d.ProfileOf("example-oauth"); !ok || p.ClientID != "example-client" {
		t.Fatalf("ProfileOf(example-oauth) = %+v, %v", p, ok)
	}
	if _, ok := d.ProfileOf("nope"); ok {
		t.Fatal("ProfileOf(nope) found")
	}
	if _, ok := (&Data{}).ProfileOf("example-oauth"); ok {
		t.Fatal("ProfileOf on nil Profiles found")
	}
}

func TestCloneCopiesMetaAndProfiles(t *testing.T) {
	d := refreshData()
	c := d.Clone()
	if !reflect.DeepEqual(c, d) {
		t.Fatalf("clone differs: %+v", c)
	}
	c.Secrets["example-refresh"].Meta["tenant"] = "changed"
	p := c.Profiles["example-oauth"]
	p.Extra["audience"] = "changed"
	p.Lifetime[0] = "jwt-exp"
	p.Meta[0] = "changed"
	c.Profiles["new"] = policy.Profile{}
	if !reflect.DeepEqual(d, refreshData()) {
		t.Fatalf("original changed through the clone: %+v", d)
	}
}
