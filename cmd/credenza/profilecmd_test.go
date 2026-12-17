// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/store"
)

// storedProfiles returns the names of the profiles in the store on disk.
func storedProfiles(t *testing.T, dir string) []string {
	t.Helper()
	d, err := store.Load(filepath.Join(dir, "store.enc"), pass)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for name := range d.Profiles {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// TestProfileShowRedactsExtra: a profile extra may hold a confidential
// client credential, so no output carries its value.
func TestProfileShowRedactsExtra(t *testing.T) {
	dir := setupDir(t)
	startServe(t, dir)
	raw := string(encodeBody(t, map[string]any{
		"token_url": "https://auth.example.com/oauth/token", "client_id": "example-client",
		"encoding": "json", "scheme": "Bearer", "lifetime": []string{"expires_in"},
		"extra": map[string]any{"client_secret": "EXAMPLE-NOT-A-SECRET"},
	}))
	credenzaIn(t, 0, raw, "profile", "add", "-dir", dir, "example-extra")
	show := credenzaIn(t, 0, "", "profile", "show", "-dir", dir, "example-extra").out.String()
	if strings.Contains(show, "EXAMPLE-NOT-A-SECRET") {
		t.Fatalf("profile show prints the extra value: %q", show)
	}
	if !strings.Contains(show, "redacted") {
		t.Fatalf("profile show does not show the redaction: %q", show)
	}
}

func TestProfileAddListShowRm(t *testing.T) {
	dir := setupDir(t)
	startServe(t, dir)
	raw := string(encodeBody(t, oauthProfile["profile"]))
	f := credenzaIn(t, 0, raw, "profile", "add", "-dir", dir, "example-oauth")
	if got := f.errb.String(); got != "credenza: profile example-oauth saved\n" {
		t.Fatalf("stderr %q", got)
	}
	if got := storedProfiles(t, dir); !slices.Equal(got, []string{"example-oauth"}) {
		t.Fatalf("stored profiles %q", got)
	}

	list := credenzaIn(t, 0, "", "profile", "list", "-dir", dir).out.String()
	lines := strings.Split(strings.TrimSuffix(list, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("list %q", list)
	}
	for i, want := range [][]string{{"NAME", "KIND"}, {"chatgpt-codex", "builtin"}, {"example-oauth", "stored"}} {
		if got := strings.Fields(lines[i]); !slices.Equal(got, want) {
			t.Fatalf("list line %d %q, want %q", i, got, want)
		}
	}

	show := credenzaIn(t, 0, "", "profile", "show", "-dir", dir, "example-oauth").out.String()
	var got map[string]any
	if err := json.Unmarshal([]byte(show), &got); err != nil {
		t.Fatalf("show %q: %v", show, err)
	}
	if got["token_url"] != "https://auth.example.com/oauth/token" || got["agent_refresh"] != "stub" {
		t.Fatalf("show %q", show)
	}
	builtin := credenzaIn(t, 0, "", "profile", "show", "-dir", dir, "chatgpt-codex").out.String()
	if !strings.Contains(builtin, `"token_url": "https://auth.openai.com/oauth/token"`) {
		t.Fatalf("show chatgpt-codex %q", builtin)
	}
	f = credenzaIn(t, 1, "", "profile", "show", "-dir", dir, "absent-profile")
	if got := f.errb.String(); got != "credenza: profile absent-profile not found\n" {
		t.Fatalf("show missing: stderr %q", got)
	}

	// Without -replace an existing profile is refused; with it, replaced.
	f = credenzaIn(t, 1, raw, "profile", "add", "-dir", dir, "example-oauth")
	if !strings.Contains(f.errb.String(), "exists") {
		t.Fatalf("stderr %q", f.errb)
	}
	changed := strings.Replace(raw, `"example-client"`, `"other-client"`, 1)
	credenzaIn(t, 0, changed, "profile", "add", "-dir", dir, "-replace", "example-oauth")
	if show := credenzaIn(t, 0, "", "profile", "show", "-dir", dir, "example-oauth").out.String(); !strings.Contains(show, "other-client") {
		t.Fatalf("replace not stored: %q", show)
	}

	// A profile a secret uses cannot be removed.
	credenzaIn(t, 0, refreshFirst+"\n", "secret", "add", "-dir", dir,
		"-type", "refresh", "-profile", "example-oauth", "-host", "api.example.com", "example-oauth")
	before := storeBytes(t, dir)
	f = credenzaIn(t, 1, "", "profile", "rm", "-dir", dir, "example-oauth")
	if !strings.Contains(f.errb.String(), "used by secret") {
		t.Fatalf("rm in use: stderr %q", f.errb)
	}
	if !bytes.Equal(before, storeBytes(t, dir)) {
		t.Fatal("store.enc changed")
	}
	credenzaIn(t, 0, "", "secret", "rm", "-dir", dir, "example-oauth")
	f = credenzaIn(t, 0, "", "profile", "rm", "-dir", dir, "example-oauth")
	if got := f.errb.String(); got != "credenza: profile example-oauth removed\n" {
		t.Fatalf("rm stderr %q", got)
	}
	if got := storedProfiles(t, dir); len(got) != 0 {
		t.Fatalf("stored profiles after rm %q", got)
	}

	t.Run("bad input", func(t *testing.T) {
		before := storeBytes(t, dir)
		for _, in := range []string{
			"",
			"not json",
			`{"token_url":"http://auth.example.com/oauth/token"}`,
			strings.Replace(raw, `"encoding"`, `"unknown_member":1,"encoding"`, 1),
			raw + strings.Repeat(" ", 64<<10),
		} {
			f := credenzaIn(t, 1, in, "profile", "add", "-dir", dir, "other-oauth")
			assertOneLine(t, f.errb.String())
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatal("store.enc changed")
		}
	})
	t.Run("usage", func(t *testing.T) {
		for _, args := range [][]string{
			{"profile"},
			{"profile", "other"},
			{"profile", "add", "-dir", dir},
			{"profile", "add", "-dir", dir, "Bad Name"},
			{"profile", "rm", "-dir", dir, "Bad Name"},
			{"profile", "show", "-dir", dir},
		} {
			f := credenzaIn(t, 2, raw, args...)
			assertOneLine(t, f.errb.String())
		}
	})
}

func TestProfileAddBuiltinNameRefused(t *testing.T) {
	dir := setupDir(t)
	startServe(t, dir)
	raw := string(encodeBody(t, oauthProfile["profile"]))
	before := storeBytes(t, dir)
	for _, args := range [][]string{
		{"profile", "add", "-dir", dir, "chatgpt-codex"},
		{"profile", "add", "-dir", dir, "-replace", "chatgpt-codex"},
		{"profile", "rm", "-dir", dir, "chatgpt-codex"},
	} {
		f := credenzaIn(t, 1, raw, args...)
		if !strings.Contains(f.errb.String(), "built in") {
			t.Fatalf("%v: stderr %q", args, f.errb)
		}
		assertOneLine(t, f.errb.String())
	}
	if !bytes.Equal(before, storeBytes(t, dir)) || len(storedProfiles(t, dir)) != 0 {
		t.Fatal("store.enc changed")
	}
}
