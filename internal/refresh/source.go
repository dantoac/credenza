// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package refresh

import (
	"context"

	"github.com/dantoac/credenza/v4/internal/store"
)

// Source gives the proxy the value to inject for a secret: the stored
// value of a static secret, or the current access token of a renewable
// one.
type Source struct {
	View    func() *store.Data
	Manager *Manager
}

// Value returns the value of the secret name and the scheme that goes
// before it. A static secret gives its value, an empty scheme and false;
// a renewable one gives Manager.Token, its profile's scheme and true. An
// unknown name or an empty value gives ErrNoSecret; a renewable secret
// that cannot be renewed gives Manager.Token's error with renewable true.
func (s *Source) Value(ctx context.Context, name string) (value, scheme string, renewable bool, err error) {
	d := s.View()
	if d == nil {
		return "", "", false, ErrNoSecret
	}
	sec, ok := d.Secrets[name]
	if !ok {
		return "", "", false, ErrNoSecret
	}
	if !sec.Renewable() {
		if sec.Value == "" {
			return "", "", false, ErrNoSecret
		}
		return sec.Value, "", false, nil
	}
	p, ok := d.ProfileOf(sec.Profile)
	if !ok || sec.RefreshToken == "" {
		return "", "", false, ErrNoSecret
	}
	tok, err := s.Manager.Token(ctx, name)
	if err != nil {
		return "", "", true, err
	}
	return tok, p.Scheme, true, nil
}

// Stale tells the Manager that the upstream refused used for name with
// 401.
func (s *Source) Stale(name, used string) {
	s.Manager.Stale(name, used)
}
