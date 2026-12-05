// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"maps"
	"slices"
	"time"
)

// SecretState is the renewer state of a renewable secret, without
// values. State is "idle", "ok", "retrying" or "needs-login"; LastError
// is a fixed code (see refresh.Status).
type SecretState struct {
	Name, Profile, State string
	Expires, LastRefresh time.Time
	LastError            string
}

// SecretStatus returns the state of every renewable secret, sorted by
// name; nothing for a principal other than the owner. A secret the
// renewer has no state for is "idle".
func (s *Service) SecretStatus(p Principal) []SecretState {
	if ownerOnly(p) != nil {
		return nil
	}
	d := s.State.View()
	var out []SecretState
	for _, name := range slices.Sorted(maps.Keys(d.Secrets)) {
		sec := d.Secrets[name]
		if !sec.Renewable() {
			continue
		}
		st := s.refreshStatus(name)
		out = append(out, SecretState{
			Name: name, Profile: sec.Profile, State: st.State,
			Expires: st.Expires, LastRefresh: st.LastRefresh, LastError: st.LastError,
		})
	}
	return out
}
