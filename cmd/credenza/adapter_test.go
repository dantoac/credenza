// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	adapterToken   = "EXAMPLE-NOT-A-SECRET-1"
	adapterAccount = "acct-example"
)

// codexToken is a token of a chatgpt-codex secret with meta.
func codexToken(meta map[string]string) issued {
	return issued{Env: "CODEX_TOKEN", Token: adapterToken, Type: "refresh", Profile: codexProfile, Meta: meta}
}

// prepareCodex runs the codex-chatgpt adapter in a fresh directory with
// the environment env and the home given, and fails on any note.
func prepareCodex(t *testing.T, tok issued, now time.Time, env map[string]string, home string) (dir string, set map[string]string, unset []string, err error) {
	t.Helper()
	dir, set, unset, notes, err := prepareCodexNotes(t, tok, now, env, home)
	if len(notes) != 0 {
		t.Fatalf("notes %q", notes)
	}
	return dir, set, unset, err
}

// prepareCodexNotes is prepareCodex that returns the notes.
func prepareCodexNotes(t *testing.T, tok issued, now time.Time, env map[string]string, home string) (dir string, set map[string]string, unset, notes []string, err error) {
	t.Helper()
	dir = t.TempDir()
	note := func(s string) { notes = append(notes, s) }
	set, unset, err = codexChatGPT{}.prepare(dir, tok, now, func(k string) string { return env[k] }, home, note)
	return dir, set, unset, notes, err
}

func TestAdapterForProfileAndTool(t *testing.T) {
	if a := adapterFor("chatgpt-codex", "/usr/local/bin/codex"); a == nil || a.name() != "codex-chatgpt" {
		t.Fatalf("chatgpt-codex with codex: %v", a)
	}
	for _, c := range [][2]string{{"chatgpt-codex", "claude"}, {"", "codex"}, {"other", "codex"}, {"chatgpt-codex", "/usr/bin/codex-other"}} {
		if a := adapterFor(c[0], c[1]); a != nil {
			t.Errorf("adapterFor(%q, %q) = %s, want none", c[0], c[1], a.name())
		}
	}
}

func TestCodexAuthJSONFields(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 30, 0, 0, time.FixedZone("x", -3*3600))
	dir, set, unset, err := prepareCodex(t, codexToken(map[string]string{"account_id": adapterAccount}), now, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(dir, "codex-home")
	if set["CODEX_HOME"] != home || len(set) != 1 {
		t.Fatalf("set %v", set)
	}
	if !slices.Equal(unset, []string{"OPENAI_API_KEY", "CODEX_API_KEY"}) {
		t.Fatalf("unset %v", unset)
	}
	assertFileMode(t, home, 0o700|os.ModeDir)
	authFile := filepath.Join(home, "auth.json")
	assertFileMode(t, authFile, 0o600)

	var auth map[string]json.RawMessage
	if err := json.Unmarshal([]byte(readFile(t, authFile)), &auth); err != nil {
		t.Fatal(err)
	}
	if keys := sortedKeys(auth); !slices.Equal(keys, []string{"OPENAI_API_KEY", "auth_mode", "last_refresh", "tokens"}) {
		t.Fatalf("keys %v", keys)
	}
	if string(auth["OPENAI_API_KEY"]) != "null" || string(auth["auth_mode"]) != `"chatgpt"` {
		t.Fatalf("OPENAI_API_KEY %s, auth_mode %s", auth["OPENAI_API_KEY"], auth["auth_mode"])
	}
	if string(auth["last_refresh"]) != `"2026-12-05T13:30:00Z"` {
		t.Fatalf("last_refresh %s", auth["last_refresh"])
	}
	var tokens map[string]string
	if err := json.Unmarshal(auth["tokens"], &tokens); err != nil {
		t.Fatal(err)
	}
	if keys := sortedKeys(tokens); !slices.Equal(keys, []string{"access_token", "account_id", "id_token", "refresh_token"}) {
		t.Fatalf("token keys %v", keys)
	}
	if tokens["access_token"] != adapterToken || tokens["refresh_token"] != adapterToken || tokens["account_id"] != adapterAccount {
		t.Fatalf("tokens do not hold the credenza token and account")
	}
}

func TestCodexIDTokenShape(t *testing.T) {
	idToken := func(meta map[string]string) (header, body map[string]any) {
		t.Helper()
		dir, _, _, err := prepareCodex(t, codexToken(meta), time.Now(), nil, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		var auth struct {
			Tokens struct {
				IDToken string `json:"id_token"`
			} `json:"tokens"`
		}
		if err := json.Unmarshal([]byte(readFile(t, filepath.Join(dir, "codex-home", "auth.json"))), &auth); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(auth.Tokens.IDToken, ".")
		if len(parts) != 3 || slices.Contains(parts, "") {
			t.Fatalf("id_token has %d parts or an empty one", len(parts))
		}
		if strings.ContainsAny(auth.Tokens.IDToken, "=+/") {
			t.Fatalf("id_token is not base64url without padding")
		}
		for i, out := range []*map[string]any{&header, &body} {
			raw, err := base64.RawURLEncoding.DecodeString(parts[i])
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatal(err)
			}
		}
		return header, body
	}

	header, body := idToken(map[string]string{"account_id": adapterAccount, "plan_type": "plus"})
	if header["alg"] != "none" || header["typ"] != "JWT" || len(header) != 2 {
		t.Fatalf("header %v", header)
	}
	if len(body) != 1 {
		t.Fatalf("body keys %v", sortedKeys(body))
	}
	claims, _ := body["https://api.openai.com/auth"].(map[string]any)
	if claims["chatgpt_account_id"] != adapterAccount || claims["chatgpt_plan_type"] != "plus" || len(claims) != 2 {
		t.Fatalf("claims %v", claims)
	}

	_, body = idToken(map[string]string{"account_id": adapterAccount})
	claims, _ = body["https://api.openai.com/auth"].(map[string]any)
	if _, ok := claims["chatgpt_plan_type"]; ok || len(claims) != 1 || claims["chatgpt_account_id"] != adapterAccount {
		t.Fatalf("claims without plan_type %v", claims)
	}
	for _, k := range []string{"email", "exp"} {
		if _, ok := body[k]; ok {
			t.Fatalf("body has %s", k)
		}
	}
}

func TestCodexConfigSymlink(t *testing.T) {
	tok := codexToken(map[string]string{"account_id": adapterAccount})
	const body = "model = \"example\"\n"
	cases := []struct {
		name string
		// setup prepares home and returns the inherited CODEX_HOME and the
		// config.toml that must be linked, "" for none.
		setup func(t *testing.T, home string) (codexHome, config string)
	}{
		{"home", func(t *testing.T, home string) (string, string) {
			return "", writeCodexFile(t, filepath.Join(home, ".codex"), "config.toml", body)
		}},
		{"home without config.toml", func(t *testing.T, home string) (string, string) {
			if err := os.Mkdir(filepath.Join(home, ".codex"), 0o700); err != nil {
				t.Fatal(err)
			}
			return "", ""
		}},
		{"no Codex home", func(t *testing.T, home string) (string, string) {
			return "", ""
		}},
		{"inherited CODEX_HOME", func(t *testing.T, home string) (string, string) {
			writeCodexFile(t, filepath.Join(home, ".codex"), "config.toml", "model = \"home\"\n")
			inherited := filepath.Join(t.TempDir(), "codex")
			return inherited, writeCodexFile(t, inherited, "config.toml", body)
		}},
		{"relative CODEX_HOME", func(t *testing.T, home string) (string, string) {
			work := t.TempDir()
			t.Chdir(work)
			orig := writeCodexFile(t, filepath.Join(work, "rel-codex"), "config.toml", body)
			// The link names the absolute path: the child may change directory.
			abs, err := filepath.Abs(orig)
			if err != nil {
				t.Fatal(err)
			}
			return "rel-codex", abs
		}},
		{"CODEX_HOME that does not exist", func(t *testing.T, home string) (string, string) {
			writeCodexFile(t, filepath.Join(home, ".codex"), "config.toml", "model = \"home\"\n")
			return filepath.Join(t.TempDir(), "missing"), ""
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			codexHome, config := c.setup(t, home)
			dir, _, _, err := prepareCodex(t, tok, time.Now(), map[string]string{"CODEX_HOME": codexHome}, home)
			if err != nil {
				t.Fatal(err)
			}
			ch := filepath.Join(dir, "codex-home")
			if config == "" {
				assertNotExist(t, filepath.Join(ch, "config.toml"))
				return
			}
			assertLink(t, filepath.Join(ch, "config.toml"), config)
			if got := readFile(t, filepath.Join(ch, "config.toml")); got != body {
				t.Fatalf("linked config reads %q", got)
			}
		})
	}

	// A Codex home that does not exist gets nothing: no link, nothing made.
	t.Run("nothing made", func(t *testing.T) {
		home := t.TempDir()
		missing := filepath.Join(t.TempDir(), "missing")
		for _, env := range []map[string]string{nil, {"CODEX_HOME": missing}} {
			dir, _, _, err := prepareCodex(t, tok, time.Now(), env, home)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{"config.toml", "sessions", "archived_sessions", "history.jsonl"} {
				assertNotExist(t, filepath.Join(dir, "codex-home", n))
			}
			assertNotExist(t, filepath.Join(home, ".codex"))
			assertNotExist(t, missing)
		}
	})
}

func TestCodexSessionsSymlink(t *testing.T) {
	home := t.TempDir()
	src := filepath.Join(home, ".codex")
	history := writeCodexFile(t, src, "history.jsonl", "{}\n")
	sessions := filepath.Join(src, "sessions")
	archived := filepath.Join(src, "archived_sessions")
	for _, d := range []string{sessions, archived} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A read of the home's auth.json would fail: it has no permissions.
	origAuth := writeCodexFile(t, src, "auth.json", "EXAMPLE-NOT-A-SECRET-9")
	if err := os.Chmod(origAuth, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(origAuth, 0o600) })

	dir, _, _, err := prepareCodex(t, codexToken(map[string]string{"account_id": adapterAccount}), time.Now(), nil, home)
	if err != nil {
		t.Fatal(err)
	}
	ch := filepath.Join(dir, "codex-home")
	assertLink(t, filepath.Join(ch, "sessions"), sessions)
	assertLink(t, filepath.Join(ch, "archived_sessions"), archived)
	assertLink(t, filepath.Join(ch, "history.jsonl"), history)
	for _, d := range []string{"sessions", "archived_sessions"} {
		if err := os.WriteFile(filepath.Join(ch, d, "rollout.jsonl"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := readFile(t, filepath.Join(src, d, "rollout.jsonl")); got != "{}\n" {
			t.Fatalf("%s file in the original reads %q", d, got)
		}
	}

	// auth.json is the adapter's own file, never a link to the home's.
	fi, err := os.Lstat(filepath.Join(ch, "auth.json"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("codex-home/auth.json is not a regular file: %v", err)
	}
	if strings.Contains(readFile(t, filepath.Join(ch, "auth.json")), "EXAMPLE-NOT-A-SECRET-9") {
		t.Fatalf("the home's auth.json was copied")
	}

	// Removing the run directory removes the links, not what they point to.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{sessions, archived} {
		if got := readFile(t, filepath.Join(d, "rollout.jsonl")); got != "{}\n" {
			t.Fatalf("%s file after cleanup reads %q", filepath.Base(d), got)
		}
	}
	if got := readFile(t, history); got != "{}\n" {
		t.Fatalf("history after cleanup reads %q", got)
	}
	if _, err := os.Lstat(origAuth); err != nil {
		t.Fatalf("the home's auth.json is gone: %v", err)
	}
}

// TestCodexCreatesMissingEntries: in a Codex home that exists, the
// session directories and the history are made there when missing, so
// what Codex writes in them outlives the run; config.toml is not.
func TestCodexCreatesMissingEntries(t *testing.T) {
	home := t.TempDir()
	src := filepath.Join(home, ".codex")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, _, _, err := prepareCodex(t, codexToken(map[string]string{"account_id": adapterAccount}), time.Now(), nil, home)
	if err != nil {
		t.Fatal(err)
	}
	ch := filepath.Join(dir, "codex-home")
	for _, d := range []string{"sessions", "archived_sessions"} {
		assertFileMode(t, filepath.Join(src, d), 0o700|os.ModeDir)
		assertLink(t, filepath.Join(ch, d), filepath.Join(src, d))
	}
	history := filepath.Join(src, "history.jsonl")
	assertFileMode(t, history, 0o600)
	if got := readFile(t, history); got != "" {
		t.Fatalf("new history reads %q", got)
	}
	assertLink(t, filepath.Join(ch, "history.jsonl"), history)
	assertNotExist(t, filepath.Join(src, "config.toml"))
	assertNotExist(t, filepath.Join(ch, "config.toml"))
}

// TestCodexEntryStatError: an entry that cannot be checked (here a link
// loop) is skipped with one fixed note naming it; the others are linked.
func TestCodexEntryStatError(t *testing.T) {
	home := t.TempDir()
	src := filepath.Join(home, ".codex")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(src, "sessions")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	dir, _, _, notes, err := prepareCodexNotes(t, codexToken(map[string]string{"account_id": adapterAccount}), time.Now(), nil, home)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"cannot check sessions in the Codex home; not linked"}; !slices.Equal(notes, want) {
		t.Fatalf("notes %q, want %q", notes, want)
	}
	ch := filepath.Join(dir, "codex-home")
	assertNotExist(t, filepath.Join(ch, "sessions"))
	assertLink(t, filepath.Join(ch, "archived_sessions"), filepath.Join(src, "archived_sessions"))
	assertLink(t, filepath.Join(ch, "history.jsonl"), filepath.Join(src, "history.jsonl"))
}

// TestCodexHomeStatError: a Codex home that cannot be read (a loop or a
// dangling link) is skipped with one note, and nothing is linked.
func TestCodexHomeStatError(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, src string)
	}{
		{"link loop", func(t *testing.T, src string) {
			if err := os.Symlink(src, src); err != nil {
				t.Fatal(err)
			}
		}},
		{"dangling link", func(t *testing.T, src string) {
			if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), src); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			src := filepath.Join(home, ".codex")
			tc.make(t, src)
			dir, _, _, notes, err := prepareCodexNotes(t, codexToken(map[string]string{"account_id": adapterAccount}), time.Now(), map[string]string{"CODEX_HOME": src}, home)
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"cannot read the Codex home; not linked"}; !slices.Equal(notes, want) {
				t.Fatalf("notes %q, want %q", notes, want)
			}
			ch := filepath.Join(dir, "codex-home")
			for _, n := range []string{"config.toml", "sessions", "archived_sessions", "history.jsonl"} {
				assertNotExist(t, filepath.Join(ch, n))
			}
		})
	}
}

func TestCodexMissingAccountID(t *testing.T) {
	for _, meta := range []map[string]string{nil, {"plan_type": "plus"}, {"account_id": ""}} {
		dir, set, unset, err := prepareCodex(t, codexToken(meta), time.Now(), nil, t.TempDir())
		if err == nil || err.Error() != "secret for CODEX_TOKEN has no account_id" {
			t.Fatalf("meta %v: err %v", meta, err)
		}
		if set != nil || unset != nil {
			t.Fatalf("set %v, unset %v", set, unset)
		}
		assertEmptyDir(t, dir)
	}
}

// TestCodexAuthKeysMatchReal compares the key paths of the auth.json the
// adapter writes with those of a real Codex auth.json named by
// CRZ_REAL_CODEX_AUTH. It reads and prints names only, never a value.
func TestCodexAuthKeysMatchReal(t *testing.T) {
	path := os.Getenv("CRZ_REAL_CODEX_AUTH")
	if path == "" {
		t.Skip("CRZ_REAL_CODEX_AUTH is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(errors.New("cannot read the file CRZ_REAL_CODEX_AUTH names"))
	}
	var real any
	err = json.Unmarshal(raw, &real)
	clear(raw)
	if err != nil {
		t.Fatal(errors.New("the file CRZ_REAL_CODEX_AUTH names is not JSON"))
	}
	realKeys := keyPaths(real, "", true)

	dir, _, _, err := prepareCodex(t, codexToken(map[string]string{"account_id": adapterAccount, "plan_type": "plus"}), time.Now(), nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var ours any
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(dir, "codex-home", "auth.json"))), &ours); err != nil {
		t.Fatal(err)
	}
	ourKeys := keyPaths(ours, "", false)
	t.Logf("adapter key paths: %s", strings.Join(ourKeys, " "))
	t.Logf("real key paths (non-null values): %s", strings.Join(realKeys, " "))
	for _, k := range ourKeys {
		if k == "OPENAI_API_KEY" {
			// null in a ChatGPT login: the real file has the key, not a value.
			if m, ok := real.(map[string]any); !ok || !hasKey(m, k) {
				t.Errorf("the real auth.json has no %s key", k)
			}
			continue
		}
		if !slices.Contains(realKeys, k) {
			t.Errorf("the adapter writes %s; the real auth.json has no value there", k)
		}
	}
}

// keyPaths lists the dotted paths of the leaves of v, in order; with
// nonNull, only those whose value is not null. It never looks at a value
// beyond its kind.
func keyPaths(v any, prefix string, nonNull bool) []string {
	m, ok := v.(map[string]any)
	if !ok {
		if v == nil && nonNull {
			return nil
		}
		return []string{prefix}
	}
	var out []string
	for _, k := range sortedKeys(m) {
		p := k
		if prefix != "" {
			p = prefix + "." + k
		}
		out = append(out, keyPaths(m[k], p, nonNull)...)
	}
	return out
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// writeCodexFile writes body to dir/name, creating dir, and returns the
// file's path.
func writeCodexFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// assertLink fails unless link is a symbolic link to target.
func assertLink(t *testing.T, link, target string) {
	t.Helper()
	got, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("%s is not a link: %v", link, err)
	}
	if got != target {
		t.Fatalf("%s points to %s, want %s", link, got, target)
	}
}

// assertFileMode fails unless path has exactly mode (type and permissions).
func assertFileMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != mode {
		t.Fatalf("%s has mode %v, want %v", filepath.Base(path), fi.Mode(), mode)
	}
}
