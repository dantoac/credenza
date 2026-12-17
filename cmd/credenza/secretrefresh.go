// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/store"
)

const (
	// importCodexAuth is the -import value that reads a Codex auth.json.
	importCodexAuth = "codex-auth"
	// codexProfile is the built-in profile an imported Codex login uses.
	codexProfile = "chatgpt-codex"
	// codexAccountMeta is the meta key of the ChatGPT account id.
	codexAccountMeta = "account_id"
	// maxCodexAuth bounds the auth.json read from standard input.
	maxCodexAuth = 64 << 10
)

// Fixed messages: none of them repeats any of the input.
var (
	errCodexAuthTerminal = errors.New("codex-auth: pipe auth.json to standard input")
	errCodexAuthLong     = fmt.Errorf("codex-auth: the input is longer than %d bytes", maxCodexAuth)
	errCodexAuthNotJSON  = errors.New("codex-auth: the input is not a Codex auth.json")
	errCodexAuthNoToken  = errors.New("codex-auth: the input has no refresh token (is it a ChatGPT login?)")
)

// metaFlag collects repeated -meta k=v flags. Meta values are public
// metadata, never secrets.
type metaFlag map[string]string

func (m *metaFlag) String() string { return "" }

func (m *metaFlag) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok || !policy.ValidMetaKey(k) {
		return errors.New("want -meta key=value")
	}
	// The server checks the pair again; a bad value is a usage error here.
	if policy.CheckMeta(map[string]string{k: v}) != nil {
		return errors.New("invalid -meta value (want 1 to 256 printable ASCII bytes)")
	}
	if _, dup := (*m)[k]; dup {
		return errors.New("duplicate -meta key")
	}
	if *m == nil {
		*m = metaFlag{}
	}
	(*m)[k] = v
	return nil
}

// renewableFlags are the secret add flags of a renewable secret.
type renewableFlags struct {
	typ, profile, from string
	meta               metaFlag
}

func addRenewableFlags(fs *flag.FlagSet) *renewableFlags {
	r := &renewableFlags{}
	fs.StringVar(&r.typ, "type", store.TypeStatic, "secret type: static or refresh")
	fs.StringVar(&r.profile, "profile", "", "refresh profile of a refresh secret")
	fs.Var(&r.meta, "meta", "public metadata key=value of a refresh secret; repeatable")
	fs.StringVar(&r.from, "import", "", "read a refresh secret from a login file: codex-auth")
	return r
}

// check applies -import and the rules between the flags. It returns a
// usage reason, empty when the flags are valid. header is the -header
// value, already one of policy.CredentialHeaders.
func (r *renewableFlags) check(fs *flag.FlagSet, header string) string {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	switch {
	case r.from == "":
	case r.from != importCodexAuth:
		return "invalid -import (want " + importCodexAuth + ")"
	case set["type"] && r.typ != store.TypeRefresh:
		return "-import " + importCodexAuth + " loads a refresh secret"
	default:
		r.typ = store.TypeRefresh
		if !set["profile"] {
			r.profile = codexProfile
		}
	}
	switch r.typ {
	case store.TypeStatic:
		if set["profile"] || len(r.meta) > 0 {
			return "-profile and -meta need -type refresh"
		}
	case store.TypeRefresh:
		if r.profile == "" {
			return "-type refresh needs -profile"
		}
		if !policy.ValidProfileName(r.profile) {
			return "invalid -profile name"
		}
		if header != policy.CredentialHeaders[0] {
			return "a refresh secret travels in " + policy.CredentialHeaders[0] + " only"
		}
	default:
		return "invalid -type (want " + store.TypeStatic + " or " + store.TypeRefresh + ")"
	}
	return ""
}

// loadRenewable reads the refresh token, from a terminal without echo or from
// standard input, and adds it, the profile and the meta to body.
func (c *cli) loadRenewable(r *renewableFlags, body map[string]any) error {
	meta := maps.Clone(r.meta)
	var token string
	if r.from == importCodexAuth {
		t, account, err := c.codexAuth()
		if err != nil {
			return err
		}
		token = t
		if _, ok := meta[codexAccountMeta]; !ok && account != "" {
			if meta == nil {
				meta = metaFlag{}
			}
			meta[codexAccountMeta] = account
		}
	} else {
		t, err := c.readValue("refresh token: ", "refresh token")
		if err != nil {
			return err
		}
		token = t
	}
	if err := service.CheckSecretValue(token); err != nil {
		// Its fixed messages name a secret value; this is a refresh token.
		return errors.New(strings.Replace(err.Error(), "secret value", "refresh token", 1))
	}
	body["type"] = store.TypeRefresh
	body["refresh_token"] = token
	body["profile"] = r.profile
	body["meta"] = map[string]string(meta)
	return nil
}

// codexAuth reads a Codex auth.json from standard input and returns its
// refresh token and account id. The input is never written anywhere and
// no error repeats any of it.
func (c *cli) codexAuth() (refreshToken, accountID string, err error) {
	if c.e.stdinTerminal {
		return "", "", errCodexAuthTerminal
	}
	raw, err := io.ReadAll(io.LimitReader(c.e.stdin, maxCodexAuth+1))
	defer clear(raw)
	if err != nil {
		return "", "", errors.New("codex-auth: cannot read standard input")
	}
	if len(raw) > maxCodexAuth {
		return "", "", errCodexAuthLong
	}
	var auth struct {
		Tokens *struct {
			RefreshToken string `json:"refresh_token"`
			AccountID    string `json:"account_id"`
		} `json:"tokens"`
	}
	if json.Unmarshal(raw, &auth) != nil {
		return "", "", errCodexAuthNotJSON
	}
	if auth.Tokens == nil || auth.Tokens.RefreshToken == "" {
		return "", "", errCodexAuthNoToken
	}
	return auth.Tokens.RefreshToken, auth.Tokens.AccountID, nil
}

// secretStatus prints one line per renewable secret with its renewer
// state; the admin answer has no value to print.
func (c *cli) secretStatus(args []string) int {
	cmd := newCommand("secret status", "credenza secret status [-dir <dir>]")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	var states []struct {
		Name        string    `json:"name"`
		Profile     string    `json:"profile"`
		State       string    `json:"state"`
		Expires     time.Time `json:"expires"`
		LastRefresh time.Time `json:"last_refresh"`
		LastError   string    `json:"last_error"`
	}
	if err := adminDo(*cmd.dir, "GET", "/v1/admin/secrets/status", nil, &states); err != nil {
		return c.fail(err)
	}
	w := table(c.e.stdout, "NAME", "PROFILE", "STATE", "EXPIRES", "LAST-REFRESH", "LAST-ERROR")
	for _, s := range states {
		lastErr := strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(s.LastError)
		if lastErr == "" {
			lastErr = "-"
		}
		row(w, s.Name, s.Profile, s.State, statusTime(s.Expires), statusTime(s.LastRefresh), lastErr)
	}
	return flushTable(c, w)
}

// statusTime formats a status time in UTC; an unknown one is "-".
func statusTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// metaCell formats public metadata as sorted key=value pairs; none is "-".
func metaCell(meta map[string]string) string {
	var pairs []string
	for _, k := range slices.Sorted(maps.Keys(meta)) {
		pairs = append(pairs, k+"="+meta[k])
	}
	return list(pairs)
}
