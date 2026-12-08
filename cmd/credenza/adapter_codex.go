// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// codexLinked are the entries of the user's Codex home that the
// temporary one links to: the configuration, the session rollouts, the
// archived ones and the message history, so conversations can be resumed.
// Names as in openai/codex rust-v0.174.0. auth.json is never one of them.
var codexLinked = []string{"config.toml", "sessions", "archived_sessions", "history.jsonl"}

// codexMade says how a missing entry is made in an existing Codex home
// before it is linked, so what Codex writes there outlives the run:
// "dir", "file", or "" for one linked only when it exists.
var codexMade = map[string]string{"sessions": "dir", "archived_sessions": "dir", "history.jsonl": "file"}

// codexChatGPT logs Codex in with a ChatGPT login whose tokens are the
// credenza token: a temporary CODEX_HOME holding an auth.json that only
// works through the proxy.
type codexChatGPT struct{}

func (codexChatGPT) name() string { return "codex-chatgpt" }

func (codexChatGPT) prepare(dir string, tok issued, now time.Time, getenv func(string) string, home string, note func(string)) (map[string]string, []string, error) {
	account := tok.Meta[codexAccountMeta]
	if account == "" {
		return nil, nil, fmt.Errorf("secret for %s has no account_id", tok.Env)
	}
	auth, err := json.Marshal(map[string]any{
		"auth_mode":      "chatgpt",
		"OPENAI_API_KEY": nil,
		"tokens": map[string]string{
			"id_token":      codexIDToken(account, tok.Meta["plan_type"]),
			"access_token":  tok.Token,
			"refresh_token": tok.Token,
			"account_id":    account,
		},
		"last_refresh": now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("cannot encode the Codex login")
	}
	ch := filepath.Join(dir, "codex-home")
	if err := os.Mkdir(ch, 0o700); err != nil {
		return nil, nil, fmt.Errorf("cannot create the Codex home")
	}
	if err := writeNew(filepath.Join(ch, "auth.json"), auth); err != nil {
		return nil, nil, fmt.Errorf("cannot write the Codex login")
	}
	if src := codexUserHome(getenv, home); src != "" {
		if err := linkCodexHome(src, ch, note); err != nil {
			return nil, nil, err
		}
	}
	return map[string]string{"CODEX_HOME": ch}, []string{"OPENAI_API_KEY", "CODEX_API_KEY"}, nil
}

// linkCodexHome links the entries of codexLinked of the user's Codex home
// src into ch. When src is not a directory nothing is made or linked. A
// missing session directory or history is made first; an entry that
// cannot be checked or made is skipped with a note naming it.
func linkCodexHome(src, ch string, note func(string)) error {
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
	for _, n := range codexLinked {
		target := filepath.Join(src, n)
		_, err := os.Stat(target)
		switch {
		case err == nil:
		case !errors.Is(err, fs.ErrNotExist):
			note(fmt.Sprintf("cannot check %s in the Codex home; not linked", n))
			continue
		case codexMade[n] == "":
			continue
		default:
			if makeCodexEntry(target, codexMade[n]) != nil {
				note(fmt.Sprintf("cannot create %s in the Codex home; not linked", n))
				continue
			}
		}
		if err := os.Symlink(target, filepath.Join(ch, n)); err != nil {
			return fmt.Errorf("cannot link %s into the Codex home", n)
		}
	}
	return nil
}

// makeCodexEntry makes a directory (0700) or an empty file (0600) at path,
// which did not exist.
func makeCodexEntry(path, kind string) error {
	if kind == "dir" {
		return os.Mkdir(path, 0o700)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// codexUserHome is the user's Codex home, made absolute: the inherited
// CODEX_HOME, or home/.codex; "" when neither is known.
func codexUserHome(getenv func(string) string, home string) string {
	src := getenv("CODEX_HOME")
	if src == "" {
		if home == "" {
			return ""
		}
		src = filepath.Join(home, ".codex")
	}
	abs, err := filepath.Abs(src)
	if err != nil {
		return ""
	}
	return abs
}

// codexIDToken is an unsigned JWT with only the claims Codex reads from a
// ChatGPT login: the account id and, when known, the plan type. It has no
// email and no expiry.
func codexIDToken(account, plan string) string {
	claims := map[string]string{"chatgpt_account_id": account}
	if plan != "" {
		claims["chatgpt_plan_type"] = plan
	}
	body, _ := json.Marshal(map[string]any{"https://api.openai.com/auth": claims})
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc(body) + "." + enc([]byte("sig"))
}

// writeNew writes b to a new file at path, mode 0600.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
