// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/store"
)

// SecretInfo describes a secret without its value or refresh token.
// Type is store.TypeStatic or store.TypeRefresh; Profile and Meta are
// set for a renewable secret only.
type SecretInfo struct {
	Name    string
	Hosts   []string
	Header  string
	Type    string
	Profile string
	Meta    map[string]string
}

// SecretInfos returns the secrets the owner assigned to p for its scopes
// (ScopeSecrets), sorted by name; nothing when p lacks the scopes
// permission.
func (s *Service) SecretInfos(p Principal) []SecretInfo {
	d := s.State.View()
	c, err := caller(d, p, client.Scopes)
	if err != nil {
		return nil
	}
	return secretInfos(d, func(name string) bool { return slices.Contains(c.ScopeSecrets, name) })
}

// secretInfos returns the secrets of d that keep accepts, sorted by name.
func secretInfos(d *store.Data, keep func(name string) bool) []SecretInfo {
	var out []SecretInfo
	for _, name := range slices.Sorted(maps.Keys(d.Secrets)) {
		if !keep(name) {
			continue
		}
		sec := d.Secrets[name]
		m := metaOf(sec)
		out = append(out, SecretInfo{
			Name: name, Hosts: slices.Clone(sec.Hosts), Header: sec.Header,
			Type: m.Type, Profile: m.Profile, Meta: m.Meta,
		})
	}
	return out
}

// SetScopes makes desired the whole set of scopes under p's ScopePrefix:
// it adds and replaces the desired ones and deletes the others under the
// prefix, dropping them from every client's Mint and DefaultScope. p's
// Mint becomes the scopes outside the prefix it already had plus the
// desired ones, sorted. Every lease minted from a scope that changed or
// went away is revoked, Self leases included, and the count goes in the
// audit reason as "revoked=<n>". p needs the scopes permission and a
// prefix; every name must start with the prefix and every grant must
// name a secret in p's ScopeSecrets (refusals are "scope" denies with
// reason "perm", "prefix" or "secret"). A scope that does not fit its
// secrets' bindings is ErrUsage. It returns the diff of the change.
func (s *Service) SetScopes(p Principal, desired map[string]policy.Scope) ([]string, error) {
	ev := audit.Event{Event: "scope", Actor: p.Name}
	var affected []string
	return s.change(&ev, func(d *store.Data) error {
		affected = nil
		c, err := caller(d, p, client.Scopes)
		if err != nil {
			return err
		}
		prefix := c.ScopePrefix
		if prefix == "" {
			return deny("prefix", "client %q has no scope prefix", p.Name)
		}
		names := slices.Sorted(maps.Keys(desired))
		checked := make(map[string]policy.Scope, len(desired))
		for _, name := range names {
			if !policy.ValidScopeName(name) {
				return usage("invalid scope name %q", name)
			}
			if !strings.HasPrefix(name, prefix) {
				return deny("prefix", "scope %q is outside the prefix %q", name, prefix)
			}
			for _, g := range desired[name].Grants {
				if !slices.Contains(c.ScopeSecrets, g.Secret) {
					return deny("secret", "scope %q: secret %q is not assigned to client %q", name, g.Secret, p.Name)
				}
			}
			sc, err := checkScope(d, name, desired[name])
			if err != nil {
				return err
			}
			checked[name] = sc
		}
		for _, name := range slices.Sorted(maps.Keys(d.Scopes)) {
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			if sc, keep := checked[name]; !keep || !reflect.DeepEqual(d.Scopes[name], sc) {
				affected = append(affected, name)
			}
		}
		removeScopes(d, func(name string) bool {
			_, keep := checked[name]
			return strings.HasPrefix(name, prefix) && !keep
		})
		maps.Copy(d.Scopes, checked)
		c = d.Clients[p.Name]
		c.Mint = slices.DeleteFunc(slices.Clone(c.Mint), func(name string) bool { return strings.HasPrefix(name, prefix) })
		c.Mint = append(c.Mint, names...)
		d.Clients[p.Name] = c
		return nil
	}, func() {
		n := 0
		for _, name := range affected {
			n += s.Tokens.RevokeScope(name)
		}
		ev.Reason = revoked(n)
	})
}
