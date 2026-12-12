// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package codex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testToken   = "EXAMPLE-NOT-A-SECRET-1"
	testAccount = "acct-example"
	fileConfig  = "# template\ncli_auth_credentials_store = \"file\"\n"
)

// opts is a set of options in a fresh directory with no user home.
func opts(t *testing.T) Options {
	t.Helper()
	return Options{
		Dir:              t.TempDir(),
		PlaceholderToken: testToken,
		AccountID:        testAccount,
		Now:              time.Date(2026, 12, 5, 10, 30, 0, 0, time.UTC),
		Getenv:           func(string) string { return "" },
		Note:             func(s string) { t.Errorf("unexpected note %q", s) },
	}
}

func write(t *testing.T, dir, name, body string) string {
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

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func notExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists or cannot be checked: %v", path, err)
	}
}

func mode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != want {
		t.Fatalf("%s has mode %v, want %v", filepath.Base(path), fi.Mode(), want)
	}
}

func link(t *testing.T, l, target string) {
	t.Helper()
	got, err := os.Readlink(l)
	if err != nil || got != target {
		t.Fatalf("%s points to %q (%v), want %s", l, got, err, target)
	}
}

func TestPrepareWritesTemporaryAuth(t *testing.T) {
	o := opts(t)
	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	if s.Home != filepath.Join(o.Dir, "codex-home") {
		t.Fatalf("home %s", s.Home)
	}
	if len(s.Env) != 1 || s.Env["CODEX_HOME"] != s.Home {
		t.Fatalf("env %v", s.Env)
	}
	if !slices.Equal(s.Unset, []string{"OPENAI_API_KEY", "CODEX_API_KEY"}) {
		t.Fatalf("unset %v", s.Unset)
	}
	mode(t, s.Home, 0o700|os.ModeDir)
	auth := filepath.Join(s.Home, "auth.json")
	mode(t, auth, 0o600)
	var got struct {
		AuthMode string            `json:"auth_mode"`
		Key      *string           `json:"OPENAI_API_KEY"`
		Tokens   map[string]string `json:"tokens"`
		Refresh  string            `json:"last_refresh"`
	}
	if err := json.Unmarshal([]byte(read(t, auth)), &got); err != nil {
		t.Fatal(err)
	}
	if got.AuthMode != "chatgpt" || got.Key != nil || got.Refresh != "2026-12-05T10:30:00Z" {
		t.Fatalf("auth %+v", got)
	}
	tk := got.Tokens
	if tk["access_token"] != testToken || tk["refresh_token"] != testToken || tk["account_id"] != testAccount || tk["id_token"] == "" {
		t.Fatalf("tokens %v", slices.Sorted(func(yield func(string) bool) {
			for k := range tk {
				yield(k)
			}
		}))
	}
}

func TestPrepareRequiresAccountID(t *testing.T) {
	o := opts(t)
	o.AccountID = ""
	s, err := Prepare(o)
	if err == nil || s != nil {
		t.Fatalf("session %v, err %v", s, err)
	}
	notExist(t, filepath.Join(o.Dir, "codex-home"))
}

func TestPrepareUsesIsolatedSessionState(t *testing.T) {
	o := opts(t)
	home := t.TempDir()
	user := filepath.Join(home, ".codex")
	write(t, user, "config.toml", "cli_auth_credentials_store = \"keyring\"\n")
	write(t, user, "history.jsonl", "{}\n")
	if err := os.Mkdir(filepath.Join(user, "sessions"), 0o700); err != nil {
		t.Fatal(err)
	}
	o.UserHome = home
	o.State = IsolatedSessionState
	o.ConfigPath = write(t, t.TempDir(), "codex-config.toml", fileConfig)

	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(s.Home, "config.toml")
	mode(t, cfg, 0o400)
	if read(t, cfg) != fileConfig {
		t.Fatal("the config is not the template")
	}
	for _, d := range []string{"sessions", "archived_sessions"} {
		mode(t, filepath.Join(s.Home, d), 0o700|os.ModeDir)
	}
	mode(t, filepath.Join(s.Home, "history.jsonl"), 0o600)
	if read(t, filepath.Join(s.Home, "history.jsonl")) != "" {
		t.Fatal("history is not new")
	}
	// Nothing of the user's home is linked or touched.
	if err := os.WriteFile(filepath.Join(s.Home, "sessions", "r.jsonl"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	notExist(t, filepath.Join(user, "sessions", "r.jsonl"))
	if read(t, filepath.Join(user, "history.jsonl")) != "{}\n" {
		t.Fatal("the user's history changed")
	}
}

func TestPrepareSharedVsIsolated(t *testing.T) {
	home := t.TempDir()
	user := filepath.Join(home, ".codex")
	cfg := write(t, user, "config.toml", "model = \"example\"\n")
	hist := write(t, user, "history.jsonl", "")
	for _, d := range []string{"sessions", "archived_sessions"} {
		if err := os.Mkdir(filepath.Join(user, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	o := opts(t)
	o.UserHome = home
	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	link(t, filepath.Join(s.Home, "config.toml"), cfg)
	link(t, filepath.Join(s.Home, "history.jsonl"), hist)
	link(t, filepath.Join(s.Home, "sessions"), filepath.Join(user, "sessions"))
	link(t, filepath.Join(s.Home, "archived_sessions"), filepath.Join(user, "archived_sessions"))
	if fi, err := os.Lstat(filepath.Join(s.Home, "auth.json")); err != nil || !fi.Mode().IsRegular() {
		t.Fatal("auth.json is not a regular file")
	}

	o = opts(t)
	o.UserHome = home
	o.State = IsolatedSessionState
	o.ConfigPath = write(t, t.TempDir(), "t.toml", fileConfig)
	s, err = Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"config.toml", "history.jsonl", "sessions", "archived_sessions"} {
		fi, err := os.Lstat(filepath.Join(s.Home, n))
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

func TestPrepareUnknownHomeSkipsUserState(t *testing.T) {
	o := opts(t)
	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"config.toml", "history.jsonl", "sessions", "archived_sessions"} {
		notExist(t, filepath.Join(s.Home, n))
	}
	// A Codex home that does not exist gets nothing made.
	o = opts(t)
	o.UserHome = t.TempDir()
	if _, err := Prepare(o); err != nil {
		t.Fatal(err)
	}
	notExist(t, filepath.Join(o.UserHome, ".codex"))
}

func TestPrepareRefusesSymlinkedCodexHomeEntries(t *testing.T) {
	outside := write(t, t.TempDir(), "elsewhere", "x")
	for _, n := range []string{"config.toml", "history.jsonl", "sessions", "archived_sessions"} {
		t.Run(n, func(t *testing.T) {
			home := t.TempDir()
			user := filepath.Join(home, ".codex")
			if err := os.Mkdir(user, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(user, n)); err != nil {
				t.Fatal(err)
			}
			o := opts(t)
			o.UserHome = home
			s, err := Prepare(o)
			if err == nil || s != nil {
				t.Fatalf("session %v, err %v", s, err)
			}
			if strings.Contains(err.Error(), testToken) || !strings.Contains(err.Error(), n) {
				t.Fatalf("err %q", err)
			}
			notExist(t, filepath.Join(o.Dir, "codex-home"))
		})
	}
}

func TestPrepareCopiesFileBackedConfigReadOnly(t *testing.T) {
	o := opts(t)
	o.State = IsolatedSessionState
	o.ConfigPath = write(t, t.TempDir(), "t.toml", "model = \"x\" # comment\ncli_auth_credentials_store = 'file' # file\n[other]\ncli_auth_credentials_store = \"keyring\"\n")
	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	mode(t, filepath.Join(s.Home, "config.toml"), 0o400)
	if read(t, filepath.Join(s.Home, "config.toml")) != read(t, o.ConfigPath) {
		t.Fatal("the copy differs")
	}
}

func TestPrepareKeyringConfigRefused(t *testing.T) {
	for name, body := range map[string]string{
		"keyring":   "cli_auth_credentials_store = \"keyring\"\n",
		"auto":      "cli_auth_credentials_store = \"auto\"\n",
		"missing":   "model = \"x\"\n",
		"unknown":   "cli_auth_credentials_store = \"other\"\n",
		"multiline": "note = \"\"\"\ncli_auth_credentials_store = \"file\"\n\"\"\"\n",
		"twice":     "cli_auth_credentials_store = \"file\"\ncli_auth_credentials_store = \"keyring\"\n",
		"symlink":   "",
	} {
		t.Run(name, func(t *testing.T) {
			o := opts(t)
			o.State = IsolatedSessionState
			dir := t.TempDir()
			if name == "symlink" {
				target := write(t, dir, "real.toml", fileConfig)
				o.ConfigPath = filepath.Join(dir, "t.toml")
				if err := os.Symlink(target, o.ConfigPath); err != nil {
					t.Fatal(err)
				}
			} else {
				o.ConfigPath = write(t, dir, "t.toml", body)
			}
			s, err := Prepare(o)
			if err == nil || s != nil {
				t.Fatalf("session %v, err %v", s, err)
			}
			notExist(t, filepath.Join(o.Dir, "codex-home"))
		})
	}
}

func TestPrepareRequiresConfigPath(t *testing.T) {
	o := opts(t)
	o.State = IsolatedSessionState
	if s, err := Prepare(o); err == nil || s != nil {
		t.Fatalf("session %v, err %v", s, err)
	}
	o.ConfigPath = filepath.Join(t.TempDir(), "missing.toml")
	if s, err := Prepare(o); err == nil || s != nil {
		t.Fatalf("missing template: session %v, err %v", s, err)
	}
	notExist(t, filepath.Join(o.Dir, "codex-home"))
}

func TestPrepareDoesNotLeakTokenInErrors(t *testing.T) {
	outside := write(t, t.TempDir(), "elsewhere", "x")
	var errs []error
	o := opts(t)
	o.AccountID = ""
	_, err := Prepare(o)
	errs = append(errs, err)

	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.Symlink(outside, filepath.Join(home, ".codex", "sessions"))
	o = opts(t)
	o.UserHome = home
	_, err = Prepare(o)
	errs = append(errs, err)

	o = opts(t)
	o.State = IsolatedSessionState
	o.ConfigPath = write(t, t.TempDir(), "t.toml", "cli_auth_credentials_store = \""+testToken+"\"\n")
	_, err = Prepare(o)
	errs = append(errs, err)

	o = opts(t)
	o.Dir = filepath.Join(t.TempDir(), "missing", testToken)
	_, err = Prepare(o)
	errs = append(errs, err)

	for i, err := range errs {
		if err == nil {
			t.Fatalf("case %d: no error", i)
		}
		if strings.Contains(err.Error(), testToken) {
			t.Fatalf("case %d: error carries the token", i)
		}
	}
}

func TestCleanupKeepsSiblingCAFiles(t *testing.T) {
	o := opts(t)
	ca := write(t, o.Dir, "bundle.pem", "EXAMPLE-NOT-A-CERT")
	home := t.TempDir()
	user := filepath.Join(home, ".codex")
	write(t, user, "history.jsonl", "{}\n")
	o.UserHome = home
	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Cleanup(); err != nil {
		t.Fatal(err)
	}
	notExist(t, s.Home)
	if read(t, ca) != "EXAMPLE-NOT-A-CERT" {
		t.Fatal("the sibling file changed")
	}
	if read(t, filepath.Join(user, "history.jsonl")) != "{}\n" {
		t.Fatal("what the links pointed to changed")
	}
	if err := s.Cleanup(); err != nil {
		t.Fatalf("second cleanup: %v", err)
	}
}

func TestPrepareAcceptsLinkInsideCodexHome(t *testing.T) {
	home := t.TempDir()
	user := filepath.Join(home, ".codex")
	real := write(t, filepath.Join(user, "store"), "history.jsonl", "{}\n")
	if err := os.Symlink(real, filepath.Join(user, "history.jsonl")); err != nil {
		t.Fatal(err)
	}
	o := opts(t)
	o.UserHome = home
	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	link(t, filepath.Join(s.Home, "history.jsonl"), filepath.Join(user, "history.jsonl"))
}

func TestPrepareSkipsUnresolvableLinkWithNote(t *testing.T) {
	home := t.TempDir()
	user := filepath.Join(home, ".codex")
	if err := os.Mkdir(user, 0o700); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(user, "sessions")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	var notes []string
	o := opts(t)
	o.UserHome = home
	o.Note = func(s string) { notes = append(notes, s) }
	s, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 1 || notes[0] != "cannot check sessions in the Codex home; not linked" {
		t.Fatalf("notes %q", notes)
	}
	notExist(t, filepath.Join(s.Home, "sessions"))
}
