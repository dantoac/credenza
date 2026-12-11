// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package codex prepares a temporary Codex home for a Codex login made
// with ChatGPT whose tokens are placeholder tokens: the home holds an
// auth.json that only works through a credenza proxy, which renews the
// real login. Nothing here talks to a network or holds a real secret.
package codex

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// StateMode says where the conversation state of a Codex home lives.
type StateMode int

const (
	// SharedUserState links the entries of the user's own Codex home, so
	// conversations can be resumed. This is what `credenza run` does.
	SharedUserState StateMode = iota
	// IsolatedSessionState never reads the user's Codex home: the
	// configuration is a read-only copy of a template and the state
	// entries are new and private to the session.
	IsolatedSessionState
)

// Options are the inputs of Prepare.
type Options struct {
	// Dir is an existing directory, owned by the caller, in which the
	// Codex home is made as Dir/codex-home. Its other contents are never
	// touched.
	Dir string
	// UserHome is the user's home directory, "" when unknown. Used only
	// by SharedUserState.
	UserHome string
	// ConfigPath is the template config.toml. Required, and read, only by
	// IsolatedSessionState.
	ConfigPath string
	// PlaceholderToken is the credenza token written as access and refresh
	// token. It is never put in an error.
	PlaceholderToken string
	AccountID        string
	PlanType         string
	// Now is the login's last_refresh; zero means the current time.
	Now time.Time
	// Getenv reads the inherited environment; nil means an empty one.
	Getenv func(string) string
	// Note takes a fixed one-line note, never carrying a value; nil drops
	// notes.
	Note  func(string)
	State StateMode
}

// Session is a prepared Codex home.
type Session struct {
	// Home is the temporary Codex home.
	Home string
	// Env is the variables to set; Unset those to remove.
	Env   map[string]string
	Unset []string
}

const (
	homeName   = "codex-home"
	storeKey   = "cli_auth_credentials_store"
	maxConfig  = 1 << 20
	userDirRel = ".codex"
)

// linked are the entries of the user's Codex home that SharedUserState
// links to, and that IsolatedSessionState makes anew: the configuration,
// the session rollouts, the archived ones and the message history. Names
// as in openai/codex rust-v0.174.0. auth.json is never one of them.
var linked = []string{"config.toml", "sessions", "archived_sessions", "history.jsonl"}

// made says how a missing entry is made before it is linked, so what Codex
// writes there outlives the run: "dir", "file", or "" for one linked only
// when it exists.
var made = map[string]string{"sessions": "dir", "archived_sessions": "dir", "history.jsonl": "file"}

// Prepare makes the Codex home in opts.Dir. On an error nothing is left
// behind and no error carries a value.
func Prepare(opts Options) (*Session, error) {
	if opts.AccountID == "" {
		return nil, errors.New("the Codex login has no account id")
	}
	if opts.State == IsolatedSessionState && opts.ConfigPath == "" {
		return nil, errors.New("an isolated Codex home needs a configuration template")
	}
	if opts.State != SharedUserState && opts.State != IsolatedSessionState {
		return nil, errors.New("unknown Codex state mode")
	}
	getenv, note := opts.Getenv, opts.Note
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if note == nil {
		note = func(string) {}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	// The template is read and checked before anything is made.
	var template []byte
	if opts.State == IsolatedSessionState {
		var err error
		if template, err = readTemplate(opts.ConfigPath); err != nil {
			return nil, err
		}
	}
	auth, err := json.Marshal(map[string]any{
		"auth_mode":      "chatgpt",
		"OPENAI_API_KEY": nil,
		"tokens": map[string]string{
			"id_token":      idToken(opts.AccountID, opts.PlanType),
			"access_token":  opts.PlaceholderToken,
			"refresh_token": opts.PlaceholderToken,
			"account_id":    opts.AccountID,
		},
		"last_refresh": now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, errors.New("cannot encode the Codex login")
	}
	home := filepath.Join(opts.Dir, homeName)
	if err := os.Mkdir(home, 0o700); err != nil {
		return nil, errors.New("cannot create the Codex home")
	}
	s := &Session{
		Home:  home,
		Env:   map[string]string{"CODEX_HOME": home},
		Unset: []string{"OPENAI_API_KEY", "CODEX_API_KEY"},
	}
	fail := func(err error) (*Session, error) {
		os.RemoveAll(home)
		return nil, err
	}
	if err := writeNew(filepath.Join(home, "auth.json"), auth, 0o600); err != nil {
		return fail(errors.New("cannot write the Codex login"))
	}
	switch opts.State {
	case IsolatedSessionState:
		err = isolate(home, opts.ConfigPath, template)
	default:
		if src := userHome(getenv, opts.UserHome); src != "" {
			err = linkHome(src, home, note)
		}
	}
	if err != nil {
		return fail(err)
	}
	return s, nil
}

// Cleanup removes the session's Codex home, and only it: never the
// directory that holds it. Links in it are removed, not what they point
// to. It is safe to call twice.
func (s *Session) Cleanup() error {
	if s == nil || s.Home == "" || filepath.Base(s.Home) != homeName {
		return nil
	}
	if err := os.RemoveAll(s.Home); err != nil {
		return errors.New("cannot remove the Codex home")
	}
	return nil
}

// isolate makes the session's own state entries and a read-only copy of
// the template, then checks the template did not change meanwhile.
func isolate(home, templatePath string, template []byte) error {
	for _, n := range linked[1:] {
		if err := makeEntry(filepath.Join(home, n), made[n]); err != nil {
			return fmt.Errorf("cannot create %s in the Codex home", n)
		}
	}
	if err := writeNew(filepath.Join(home, "config.toml"), template, 0o400); err != nil {
		return errors.New("cannot write the Codex configuration")
	}
	again, err := readTemplate(templatePath)
	if err != nil || !bytes.Equal(again, template) {
		return errors.New("the Codex configuration template changed while it was read")
	}
	return nil
}

// readTemplate reads the template config.toml without following a link and
// accepts it only when it asks for the file credential store.
func readTemplate(path string) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, errors.New("cannot read the Codex configuration template")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil || len(b) > maxConfig {
		return nil, errors.New("cannot read the Codex configuration template")
	}
	if err := checkFileStore(b); err != nil {
		return nil, err
	}
	return b, nil
}

// checkFileStore is a narrow TOML reader: it looks only at the top-level
// key cli_auth_credentials_store and accepts the document only when that
// key is set exactly once to "file". Keyring, auto, an unknown value, a
// missing key and multi-line strings (which could hide a line) are refused.
func checkFileStore(doc []byte) error {
	refuse := errors.New(`the Codex configuration must set cli_auth_credentials_store = "file"`)
	if bytes.Contains(doc, []byte(`"""`)) || bytes.Contains(doc, []byte("'''")) {
		return errors.New("the Codex configuration uses multi-line strings, which are not supported")
	}
	seen := 0
	top := true
	for _, line := range strings.Split(string(doc), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "["):
			top = false
			continue
		case !top:
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != storeKey {
			continue
		}
		seen++
		if v, ok := tomlString(val); !ok || v != "file" {
			return refuse
		}
	}
	if seen != 1 {
		return refuse
	}
	return nil
}

// tomlString is the value of a basic or literal single-line string, with
// an optional trailing comment.
func tomlString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || (s[0] != '"' && s[0] != '\'') {
		return "", false
	}
	end := strings.IndexByte(s[1:], s[0])
	if end < 0 {
		return "", false
	}
	if rest := strings.TrimSpace(s[end+2:]); rest != "" && !strings.HasPrefix(rest, "#") {
		return "", false
	}
	return s[1 : end+1], true
}

// linkHome links the entries of linked of the user's Codex home src into
// home. When src is not a directory nothing is made or linked. A missing
// session directory or history is made first; an entry that cannot be
// checked or made is skipped with a note naming it. An entry that is a link
// or not the expected kind is refused.
func linkHome(src, home string, note func(string)) error {
	fi, err := os.Stat(src)
	if err != nil {
		// A missing home is normal. A dangling link, a loop or an
		// unreadable home is not: every entry is skipped, so say so.
		if _, lerr := os.Lstat(src); errors.Is(err, fs.ErrNotExist) && errors.Is(lerr, fs.ErrNotExist) {
			return nil
		}
		note("cannot read the Codex home; not linked")
		return nil
	}
	if !fi.IsDir() {
		return nil
	}
	for _, n := range linked {
		target := filepath.Join(src, n)
		li, err := os.Lstat(target)
		switch {
		case err == nil:
		case !errors.Is(err, fs.ErrNotExist):
			note(fmt.Sprintf("cannot check %s in the Codex home; not linked", n))
			continue
		case made[n] == "":
			continue
		default:
			if makeEntry(target, made[n]) != nil {
				note(fmt.Sprintf("cannot create %s in the Codex home; not linked", n))
				continue
			}
			if li, err = os.Lstat(target); err != nil {
				note(fmt.Sprintf("cannot check %s in the Codex home; not linked", n))
				continue
			}
		}
		real := target
		if li.Mode()&fs.ModeSymlink != 0 {
			// A link is accepted only when it resolves inside the approved
			// home; one that cannot be resolved (a loop, a dangling link)
			// is skipped with a note.
			var ok bool
			if real, li, ok = resolveInside(src, target); !ok {
				if real == "" {
					note(fmt.Sprintf("cannot check %s in the Codex home; not linked", n))
					continue
				}
				return fmt.Errorf("the Codex home entry %s is a symbolic link outside the Codex home", n)
			}
		}
		if err := checkEntry(real, li, made[n] == "dir"); err != nil {
			return fmt.Errorf("the Codex home entry %s is refused: %w", n, err)
		}
		if err := os.Symlink(target, filepath.Join(home, n)); err != nil {
			return fmt.Errorf("cannot link %s into the Codex home", n)
		}
	}
	return nil
}

// resolveInside resolves the link target and reports whether the result
// is inside the directory src. It returns "" for the path when the link or
// the home cannot be resolved.
func resolveInside(src, target string) (string, fs.FileInfo, bool) {
	root, err := filepath.EvalSymlinks(src)
	if err != nil {
		return "", nil, false
	}
	real, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", nil, false
	}
	fi, err := os.Lstat(real)
	if err != nil {
		return "", nil, false
	}
	rel, err := filepath.Rel(root, real)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return real, fi, false
	}
	return real, fi, true
}

// checkEntry refuses an entry that is a link, or not a directory (dir) or
// regular file, and re-opens it without following links to be sure it is the
// one that was looked at.
func checkEntry(path string, li fs.FileInfo, dir bool) error {
	if li.Mode()&fs.ModeSymlink != 0 {
		return errors.New("it is a symbolic link")
	}
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW
	if dir {
		if !li.IsDir() {
			return errors.New("it is not a directory")
		}
		flags |= syscall.O_DIRECTORY
	} else if !li.Mode().IsRegular() {
		return errors.New("it is not a regular file")
	}
	f, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return errors.New("it cannot be opened without following links")
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		return errors.New("it changed while it was checked")
	}
	return nil
}

// openRegular opens a regular file without following a link.
func openRegular(path string) (*os.File, error) {
	li, err := os.Lstat(path)
	if err != nil || !li.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.OpenFile(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		f.Close()
		return nil, errors.New("changed while it was opened")
	}
	return f, nil
}

// makeEntry makes a directory (0700) or an empty file (0600) at path,
// which did not exist.
func makeEntry(path, kind string) error {
	if kind == "dir" {
		return os.Mkdir(path, 0o700)
	}
	return writeNew(path, nil, 0o600)
}

// userHome is the user's Codex home, made absolute: the inherited
// CODEX_HOME, or home/.codex; "" when neither is known.
func userHome(getenv func(string) string, home string) string {
	src := getenv("CODEX_HOME")
	if src == "" {
		if home == "" {
			return ""
		}
		src = filepath.Join(home, userDirRel)
	}
	abs, err := filepath.Abs(src)
	if err != nil {
		return ""
	}
	return abs
}

// idToken is an unsigned JWT with only the claims Codex reads from a
// ChatGPT login: the account id and, when known, the plan type. It has no
// email and no expiry.
func idToken(account, plan string) string {
	claims := map[string]string{"chatgpt_account_id": account}
	if plan != "" {
		claims["chatgpt_plan_type"] = plan
	}
	body, _ := json.Marshal(map[string]any{"https://api.openai.com/auth": claims})
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc(body) + "." + enc([]byte("sig"))
}

// writeNew writes b to a new file at path with perm.
func writeNew(path string, b []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
