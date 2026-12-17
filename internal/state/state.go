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

	"github.com/dantoac/credenza/v4/internal/store"
)

// ErrBackup wraps a backup failure after the change was saved. The change
// is on disk and published; only the backup copy is missing.
var ErrBackup = errors.New("change saved, but the backup failed")

// Saved reports whether err, returned by Apply or ApplyGen, comes with a
// change that is on disk and published although a step after the save
// failed: the sync of the store's directory (store.ErrNotSynced), the
// restore counter file (store.ErrCounterNotSaved) or the backup copy
// (ErrBackup). Any other error means nothing changed.
func Saved(err error) bool {
	return errors.Is(err, store.ErrNotSynced) || errors.Is(err, store.ErrCounterNotSaved) || errors.Is(err, ErrBackup)
}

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
// one. Nothing is published unless the store file is replaced. A failure
// after that, of the directory sync or the backup, returns the diff and an
// error Saved reports; the change is published because it is already on
// disk. See ApplyGen for the generation.
func (s *State) Apply(fn func(d *store.Data) error) (diff []string, err error) {
	diff, _, err = s.ApplyGen(fn)
	return diff, err
}

// ApplyGen is Apply that also returns the generation of the result. The
// generation is the stored one plus one when the change moved what a
// snapshot depends on (store.Data.DependencyHash), else the stored one;
// whatever fn sets it to is ignored, and so is the restore counter, which
// rises (store.NextCounter) and is written to the counter file after the
// store. The backup copy is sealed with every writer marked for
// reauthorization (see store.Writer), so a store restored from it gives
// no writer authority until the owner acts. The store on disk is loaded
// with store.Load: when its restore counter does not match, as after a
// copy put back by other means, fn already sees every writer marked, and
// the change saves the marks with a counter that matches again.
func (s *State) ApplyGen(fn func(d *store.Data) error) (diff []string, generation uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := store.Lock(s.path)
	if err != nil {
		return nil, 0, err
	}
	defer unlock()

	before, err := s.loadDisk()
	if err != nil {
		return nil, 0, err
	}
	after := before.Clone()
	if err := fn(after); err != nil {
		return nil, 0, err
	}
	after.Generation = before.Generation
	if after.DependencyHash() != before.DependencyHash() {
		after.Generation++
	}
	if err := after.Validate(); err != nil {
		return nil, 0, err
	}
	if after.Counter, err = store.NextCounter(s.path, before, s.now()); err != nil {
		return nil, 0, err
	}
	blob, backup, err := store.SealWithBackup(after, string(s.pass), store.DefaultIterations)
	if err != nil {
		return nil, 0, err
	}
	warn := store.Commit(s.path, blob, after.Counter)
	if warn != nil && !Saved(warn) {
		return nil, 0, warn
	}
	if berr := store.BackupBlob(backup, s.backupDir, s.keep, s.now()); berr != nil {
		berr = fmt.Errorf("%w: %w", ErrBackup, berr)
		if warn != nil {
			berr = fmt.Errorf("%w; %w", warn, berr)
		}
		warn = berr
	}
	s.view.Store(after)
	return Diff(before, after), after.Generation, warn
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
