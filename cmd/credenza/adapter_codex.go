// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"time"

	"github.com/dantoac/credenza/v4/client/codex"
)

// codexChatGPT logs Codex in with a ChatGPT login whose tokens are the
// credenza token: a temporary CODEX_HOME holding an auth.json that only
// works through the proxy. The work is done by package client/codex, here
// with the user's own Codex state shared.
type codexChatGPT struct{}

func (codexChatGPT) name() string { return "codex-chatgpt" }

func (codexChatGPT) prepare(dir string, tok issued, now time.Time, getenv func(string) string, home string, note func(string)) (map[string]string, []string, error) {
	account := tok.Meta[codexAccountMeta]
	if account == "" {
		return nil, nil, fmt.Errorf("secret for %s has no account_id", tok.Env)
	}
	s, err := codex.Prepare(codex.Options{
		Dir:              dir,
		UserHome:         home,
		PlaceholderToken: tok.Token,
		AccountID:        account,
		PlanType:         tok.Meta["plan_type"],
		Now:              now,
		Getenv:           getenv,
		Note:             note,
		State:            codex.SharedUserState,
	})
	if err != nil {
		return nil, nil, err
	}
	// run removes dir, and with it the Codex home, when it ends.
	return s.Env, s.Unset, nil
}
