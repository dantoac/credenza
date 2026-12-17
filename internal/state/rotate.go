// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"fmt"

	"github.com/dantoac/credenza/v4/internal/store"
)

// ErrRotateStale is returned by Rotate when the secret on disk is no
// longer the one the refresh started from: removed, made static, or
// loaded again with another refresh token. The caller drops its result.
var ErrRotateStale = errors.New("secret changed since the refresh started")

// Rotate stores newToken as the refresh token of the renewable secret
// name, provided its stored refresh token is still oldToken. It is the
// light write of a rotation: under the same mutex and store lock as
// Apply, it loads the store from disk, changes that one field, validates,
// saves and publishes, but makes no backup and computes no diff. A backup
// per rotation would push the useful copies out, and an old copy holds a
// dead refresh token anyway. Nothing is published unless Save succeeds.
// A disk that already holds newToken (a repeat after a Save that wrote
// the file but failed afterwards) is a success: the disk view is
// published.
func (s *State) Rotate(name, oldToken, newToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := store.Lock(s.path)
	if err != nil {
		return err
	}
	defer unlock()

	d, err := s.loadDisk()
	if err != nil {
		return err
	}
	sec, ok := d.Secrets[name]
	if ok && sec.Renewable() && newToken != "" && sec.RefreshToken == newToken {
		// A repeat of a rotation whose save reached the disk but
		// returned an error: done, publish what the disk holds.
		s.view.Store(d)
		return nil
	}
	if !ok || !sec.Renewable() || sec.RefreshToken != oldToken {
		return fmt.Errorf("secret %q: %w", name, ErrRotateStale)
	}
	sec.RefreshToken = newToken
	d.Secrets[name] = sec
	if err := d.Validate(); err != nil {
		return err
	}
	if err := store.Save(s.path, d, string(s.pass)); err != nil {
		return err
	}
	s.view.Store(d)
	return nil
}
