// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
)

// Perm is a permission the owner grants to a client.
type Perm string

// The permissions a client may hold.
const (
	PermMint   Perm = "mint"
	PermProxy  Perm = "proxy"
	PermScopes Perm = "scopes"
	PermHosts  Perm = "hosts"
)

var knownPerms = []Perm{PermMint, PermProxy, PermScopes, PermHosts}

// Limits of the texts and lists an answer may carry. maxScopeName is the
// longest name policy.ValidScopeName takes: four parts of 64 bytes and
// their separators.
const (
	maxName      = 128
	maxScopeName = 4*64 + 3
	maxNames     = 4096
)

// The bounds of max_session, in seconds: what serve -max-session accepts,
// 1m to 720h.
const (
	minSessionSeconds = 60
	maxSessionSeconds = 720 * 60 * 60
)

// Self is what GET /v1/self tells a client about itself: its permissions
// and what the owner assigned it. It is a public projection: names of
// secrets, never a value, and no proxy secret.
type Self struct {
	Name         string   `json:"name"`
	Perms        []Perm   `json:"perms"`
	DefaultScope string   `json:"default_scope,omitempty"`
	ProxyPort    int      `json:"proxy_port,omitempty"`
	ProxyName    string   `json:"proxy_name,omitempty"`
	UnlockHint   string   `json:"unlock_hint,omitempty"`
	ScopePrefix  string   `json:"scope_prefix,omitempty"`
	ScopeSecrets []string `json:"scope_secrets,omitempty"`
	HostPrefix   string   `json:"host_prefix,omitempty"`
	Mint         []string `json:"mint,omitempty"`
	From         []string `json:"from,omitempty"`
	Direct       bool     `json:"direct,omitempty"`
	MaxConns     int      `json:"max_conns,omitempty"`
	// MaxSessionSeconds is how long after its mint a lease for other
	// presenters can still be renewed. It does not bound the first
	// lifetime of a token, which is its grant's ttl. It is 0 when the
	// server sent none, which Self accepts only from a client without the
	// mint permission.
	MaxSessionSeconds int `json:"max_session,omitempty"`
}

// Has reports whether the client holds permission p.
func (s Self) Has(p Perm) bool { return slices.Contains(s.Perms, p) }

// selfAnswer is the body of GET /v1/self as sent. ProxySecret is read only
// to configure a client that holds the proxy permission; it never reaches
// a Self.
type selfAnswer struct {
	Name         string    `json:"name"`
	Perms        *[]string `json:"perms"`
	DefaultScope string    `json:"default_scope"`
	ProxyPort    int       `json:"proxy_port"`
	ProxyName    string    `json:"proxy_name"`
	ProxySecret  string    `json:"proxy_secret"`
	UnlockHint   string    `json:"unlock_hint"`
	ScopePrefix  string    `json:"scope_prefix"`
	ScopeSecrets []string  `json:"scope_secrets"`
	HostPrefix   string    `json:"host_prefix"`
	Mint         []string  `json:"mint"`
	From         []string  `json:"from"`
	Direct       bool      `json:"direct"`
	MaxConns     int       `json:"max_conns"`
	MaxSession   *int64    `json:"max_session"` // nil when absent, so that 0 is refused
}

// check validates the answer and returns its public projection. Absent,
// repeated or unknown permissions fail closed, as does any text a
// terminal would interpret. The error never carries a secret.
func (a *selfAnswer) check() (Self, error) {
	if !client.ValidName(a.Name) {
		return Self{}, fmt.Errorf("the server sent the client name %q, which is not valid", printable(a.Name, 80))
	}
	if a.Perms == nil {
		return Self{}, errors.New("the server sent no permissions")
	}
	perms := make([]Perm, 0, len(*a.Perms))
	for _, p := range *a.Perms {
		if !slices.Contains(knownPerms, Perm(p)) {
			return Self{}, fmt.Errorf("the server sent the unknown permission %q", printable(p, 40))
		}
		if slices.Contains(perms, Perm(p)) {
			return Self{}, fmt.Errorf("the server sent the permission %q twice", p)
		}
		perms = append(perms, Perm(p))
	}
	if err := cleanText("scope_prefix", a.ScopePrefix, maxScopeName); err != nil {
		return Self{}, err
	}
	if err := cleanText("host_prefix", a.HostPrefix, maxName); err != nil {
		return Self{}, err
	}
	if a.DefaultScope != "" && !policy.ValidScopeName(a.DefaultScope) {
		return Self{}, errors.New("the server sent a default_scope that is not a scope name")
	}
	if len(a.ScopeSecrets) > maxNames || len(a.Mint) > maxNames {
		return Self{}, errors.New("the server sent too many scope_secrets or mint")
	}
	for _, n := range a.ScopeSecrets {
		if err := cleanText("scope_secrets", n, maxName); err != nil {
			return Self{}, err
		}
	}
	for _, n := range a.Mint {
		if !policy.ValidScopeName(n) {
			return Self{}, errors.New("the server sent a mint name that is not a scope name")
		}
	}
	for _, p := range a.From {
		if _, err := netip.ParsePrefix(p); err != nil {
			return Self{}, fmt.Errorf("the server sent the network %q, which is not a prefix", printable(p, 80))
		}
	}
	if a.MaxConns < 0 || a.MaxConns > 256 {
		return Self{}, fmt.Errorf("the server sent the connection limit %d, outside 0-256", a.MaxConns)
	}
	session := 0
	if m := a.MaxSession; m != nil {
		if *m < minSessionSeconds || *m > maxSessionSeconds {
			return Self{}, fmt.Errorf("the server sent the session limit %d, outside %d-%d seconds", *m, minSessionSeconds, maxSessionSeconds)
		}
		session = int(*m)
	}
	if a.ProxyPort < 0 || a.ProxyPort > 65535 {
		return Self{}, fmt.Errorf("the server sent the proxy port %d, outside 1-65535", a.ProxyPort)
	}
	if a.ProxyName != "" {
		if err := ca.ValidProxyName(a.ProxyName); err != nil {
			return Self{}, fmt.Errorf("the server sent the proxy name %q: %v", printable(a.ProxyName, 80), err)
		}
	}
	return Self{
		Name: a.Name, Perms: perms, DefaultScope: a.DefaultScope, ProxyPort: a.ProxyPort, ProxyName: a.ProxyName,
		UnlockHint: printable(a.UnlockHint, maxHint), ScopePrefix: a.ScopePrefix, ScopeSecrets: slices.Clone(a.ScopeSecrets),
		HostPrefix: a.HostPrefix, Mint: slices.Clone(a.Mint), From: slices.Clone(a.From), Direct: a.Direct, MaxConns: a.MaxConns,
		MaxSessionSeconds: session,
	}, nil
}

// cleanText refuses a server text that is too long or that printable would
// change: a control character, an escape sequence, invalid UTF-8.
func cleanText(what, s string, max int) error {
	if len(s) > max || printable(s, max) != s {
		return fmt.Errorf("the server sent %s with characters that are not printable or too long", what)
	}
	return nil
}

// Self asks GET /v1/self: the client's own permissions and assignments.
// The answer of a client that waits for approval is an *APIError with
// Pending set. A client with the mint permission is refused an answer
// without max_session; WaitApproved does not need it.
func (c *Client) Self(ctx context.Context) (Self, error) {
	var ans selfAnswer
	if err := c.Do(ctx, "GET", "/v1/self", nil, &ans); err != nil {
		return Self{}, err
	}
	s, err := ans.check()
	if err == nil && s.Has(PermMint) && s.MaxSessionSeconds == 0 {
		err = errors.New("the server sent no session limit")
	}
	if err != nil {
		return Self{}, &BadAnswerError{URL: c.base, Err: err}
	}
	return s, nil
}

// CA asks GET /v1/ca: the credenza CA and then the proxy CA, as one PEM.
func (c *Client) CA(ctx context.Context) ([]byte, error) {
	var pem []byte
	if err := c.Do(ctx, "GET", "/v1/ca", nil, &pem); err != nil {
		return nil, err
	}
	return pem, nil
}
