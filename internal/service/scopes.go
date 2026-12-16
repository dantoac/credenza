// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"maps"
	"slices"

	"github.com/dantoac/credenza/internal/client"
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
