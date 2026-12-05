// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// codexLinked are the entries of the user's Codex home that the
// temporary one links to when they exist: the configuration, the session
// rollouts and the message history, so conversations can be resumed.
// Names as in openai/codex rust-v0.174.0. auth.json is never one of them.
var codexLinked = []string{"config.toml", "sessions", "history.jsonl"}

// codexChatGPT logs Codex in with a ChatGPT login whose tokens are the
// credenza token: a temporary CODEX_HOME holding an auth.json that only
// works through the proxy.
type codexChatGPT struct{}

func (codexChatGPT) name() string { return "codex-chatgpt" }

func (codexChatGPT) prepare(dir string, tok issued, now time.Time, getenv func(string) string, home string) (map[string]string, []string, error) {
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
	defer clear(auth)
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
		for _, n := range codexLinked {
			target := filepath.Join(src, n)
			if _, err := os.Stat(target); err != nil {
				continue
			}
			if err := os.Symlink(target, filepath.Join(ch, n)); err != nil {
				return nil, nil, fmt.Errorf("cannot link %s into the Codex home", n)
			}
		}
	}
	return map[string]string{"CODEX_HOME": ch}, []string{"OPENAI_API_KEY", "CODEX_API_KEY"}, nil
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
