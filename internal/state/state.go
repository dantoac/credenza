// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package state holds serve's live view of the store. Readers take the
// published view without locking; every change goes through Apply, which
// writes the store and a backup before the new view is published.
package state

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dantoac/credenza/internal/store"
)

// ErrBackup wraps a backup failure after the change was saved. The change
// is on disk and published; only the backup copy is missing.
var ErrBackup = errors.New("change saved, but the backup failed")

// State is the live store of a running serve.
type State struct {
	path string
	// pass is the passphrase given at unlock, kept for serve's lifetime
	// to save the store. serve already holds every decrypted secret, so
	// keeping it exposes nothing new.
	pass      []byte
	backupDir string
	keep      int
	now       func() time.Time

	mu   sync.Mutex // serializes Apply and Rotate
	view atomic.Pointer[store.Data]
}

// New returns the live state of the store at path, which d was loaded from
// with pass. It publishes a copy of d. Each successful Apply backs the
// store up to backupDir, keeping keep copies, named after now (time.Now
// if nil).
func New(path string, pass []byte, d *store.Data, backupDir string, keep int, now func() time.Time) *State {
	if now == nil {
		now = time.Now
	}
	s := &State{path: path, pass: pass, backupDir: backupDir, keep: keep, now: now}
	s.view.Store(d.Clone())
	return s
}

// View returns the published store data. It is shared by every caller
// and must not be modified; Apply replaces it with a new value and never
// changes one already published.
func (s *State) View() *store.Data {
	return s.view.Load()
}

// Apply changes the store with fn. Under the store lock it loads the store
// as it is on disk, runs fn on a copy, validates the result, saves it,
// backs it up and publishes it, and returns the value-free Diff of the
// change. Reading the disk, not the published view, keeps changes made
// meanwhile by another credenza process, and a passphrase changed
// meanwhile makes Apply fail instead of saving the store under the old
// one. Nothing is published unless Save succeeds. A backup failure after
// a successful Save returns the diff and an error wrapping ErrBackup; the
// change stays published because it is already on disk.
func (s *State) Apply(fn func(d *store.Data) error) (diff []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := store.Lock(s.path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	before, err := s.loadDisk()
	if err != nil {
		return nil, err
	}
	after := before.Clone()
	if err := fn(after); err != nil {
		return nil, err
	}
	if err := after.Validate(); err != nil {
		return nil, err
	}
	if err := store.Save(s.path, after, string(s.pass)); err != nil {
		return nil, err
	}
	berr := store.Backup(s.path, s.backupDir, s.keep, s.now())
	s.view.Store(after)
	diff = Diff(before, after)
	if berr != nil {
		return diff, fmt.Errorf("%w: %w", ErrBackup, berr)
	}
	return diff, nil
}

// loadDisk loads the store as it is on disk with serve's passphrase. The
// caller holds s.mu and the store lock.
func (s *State) loadDisk() (*store.Data, error) {
	d, err := store.Load(s.path, string(s.pass))
	if errors.Is(err, store.ErrWrongPassphrase) {
		return nil, errors.New("the store no longer opens with serve's passphrase (changed with credenza passwd?); restart serve")
	}
	return d, err
}
