// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"cmp"
	"maps"
	"slices"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

// ProfileInfo is a refresh profile as ProfileList shows it.
type ProfileInfo struct {
	Name    string
	Builtin bool
	Profile policy.Profile
}

// cloneProfile returns a copy of pr that shares no memory with it.
func cloneProfile(pr policy.Profile) policy.Profile {
	pr.Extra = maps.Clone(pr.Extra)
	pr.Lifetime = slices.Clone(pr.Lifetime)
	pr.Meta = slices.Clone(pr.Meta)
	return pr
}

// ProfilePut stores the refresh profile name. Only the owner may. A
// built-in name, or an existing one without replace, is ErrConflict; an
// invalid name or profile is ErrUsage. With agent refresh, the token URL
// host must be covered by the CA, else the error is an *UncoveredError;
// the CA is never changed here. A replace that a secret using the
// profile no longer satisfies is ErrConflict; a replace in force revokes
// every lease holding a token for a secret that uses the profile and
// drops the renewer state of each. The audit event "profile" has the
// actor, the diff and the reason "add" or "replace revoked=<n>".
func (s *Service) ProfilePut(p Principal, name string, pr policy.Profile, replace bool) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	if !policy.ValidProfileName(name) {
		return usage("invalid profile name %q", name)
	}
	if _, ok := policy.BuiltinProfile(name); ok {
		return conflict("profile %q is built in", name)
	}
	if err := pr.Validate(); err != nil {
		return usage("profile %q: %v", name, err)
	}
	if pr.AgentRefresh != "" {
		if err := s.checkCovered(pr.TokenHost()); err != nil {
			return err
		}
	}
	pr = cloneProfile(pr)
	ev := audit.Event{Event: "profile", Actor: p.Name}
	var users []string
	_, err := s.change(&ev, func(d *store.Data) error {
		ev.Reason, users = "add", nil
		if _, ok := d.Profiles[name]; ok {
			if !replace {
				return conflict("profile %q exists; use replace to overwrite it", name)
			}
			ev.Reason = "replace"
			users = profileUsers(d, name)
		}
		if d.Profiles == nil {
			d.Profiles = map[string]policy.Profile{}
		}
		d.Profiles[name] = pr
		return nil
	}, func() {
		if ev.Reason != "replace" {
			return
		}
		n := 0
		for _, sec := range users {
			n += s.Tokens.RevokeSecret(sec)
			s.forget(sec)
		}
		ev.Reason += " " + revoked(n)
	})
	return err
}

// ProfileRemove deletes the stored refresh profile name. Only the owner
// may. A built-in name, or a profile a secret uses, is ErrConflict. The
// audit reason is "rm".
func (s *Service) ProfileRemove(p Principal, name string) error {
	if err := ownerOnly(p); err != nil {
		return err
	}
	if _, ok := policy.BuiltinProfile(name); ok {
		return conflict("profile %q is built in and cannot be removed", name)
	}
	ev := audit.Event{Event: "profile", Actor: p.Name, Reason: "rm"}
	_, err := s.change(&ev, func(d *store.Data) error {
		if _, ok := d.Profiles[name]; !ok {
			return notFound("profile %q", name)
		}
		if users := profileUsers(d, name); len(users) > 0 {
			return conflict("profile %q is used by secret %q", name, users[0])
		}
		delete(d.Profiles, name)
		return nil
	}, nil)
	return err
}

// ProfileList returns the built-in and the stored profiles, sorted by
// name, as copies; nothing for a principal other than the owner.
func (s *Service) ProfileList(p Principal) []ProfileInfo {
	if ownerOnly(p) != nil {
		return nil
	}
	d := s.State.View()
	var out []ProfileInfo
	for _, name := range policy.BuiltinProfileNames() {
		pr, _ := policy.BuiltinProfile(name)
		out = append(out, ProfileInfo{Name: name, Builtin: true, Profile: pr})
	}
	for _, name := range slices.Sorted(maps.Keys(d.Profiles)) {
		out = append(out, ProfileInfo{Name: name, Profile: cloneProfile(d.Profiles[name])})
	}
	slices.SortFunc(out, func(a, b ProfileInfo) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// profileUsers returns the renewable secrets of d that use the profile
// name, sorted.
func profileUsers(d *store.Data, name string) []string {
	var out []string
	for _, sn := range slices.Sorted(maps.Keys(d.Secrets)) {
		if sec := d.Secrets[sn]; sec.Renewable() && sec.Profile == name {
			out = append(out, sn)
		}
	}
	return out
}
