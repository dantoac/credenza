// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/store"
)

const restoreSyntax = "credenza restore [-dir <dir>] <file>"

// restore installs a copy of the store, from backup/ or from anywhere
// else, as the store of dir. serve must be stopped. The file must open
// with the passphrase of the current store, which is asked once and must
// open both. Every writer of the file is marked for reauthorization and
// nothing else changes: generation, writer epochs, scopes, clients and
// secrets are the file's. The store is saved with a new restore counter
// (store.NextCounter), so no older copy matches it afterwards. The store
// it replaces is kept under backup/ first. The restore is audited.
func (c *cli) restore(args []string) int {
	cmd := newCommand("restore", restoreSyntax)
	if code, ok := c.parse(cmd, args, 1); !ok {
		return code
	}
	res, err := c.restoreStore(*cmd.dir, cmd.fs.Arg(0))
	if err != nil {
		return c.fail(err)
	}
	if res.kept != "" {
		fmt.Fprintf(c.e.stderr, "credenza: the replaced store is kept as %s\n", res.kept)
	}
	if res.auditErr != nil {
		return c.fail(fmt.Errorf("store restored, but its audit event was not written: %w", res.auditErr))
	}
	return c.done("store restored from %s; %d writer(s) need credenza client rekey before they write again", cmd.fs.Arg(0), res.writers)
}

type restoreResult struct {
	writers  int
	kept     string // backup copy of the replaced store, "" when there was none
	auditErr error
}

func (c *cli) restoreStore(dir, file string) (*restoreResult, error) {
	// The state dir is usually a separate filesystem's mount point: never
	// create it.
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("state directory %s not found (is its filesystem mounted?)", dir)
	}
	path := filepath.Join(dir, "store.enc")
	unlock, err := store.Lock(path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Under the lock and before any prompt, as the offline verbs do.
	if err := refuseServing(dir); err != nil {
		return nil, err
	}
	blob, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	pass, err := c.prompt("passphrase: ")
	if err != nil {
		return nil, err
	}
	if current != nil {
		if _, err := store.Open(current, pass); err != nil {
			return nil, fmt.Errorf("current store: %w", err)
		}
	}
	d, err := store.Open(blob, pass)
	if errors.Is(err, store.ErrWrongPassphrase) {
		return nil, fmt.Errorf("%s does not open with the passphrase of the current store (or is corrupted)", file)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if c.ctx.Err() != nil {
		return nil, errInterrupted
	}
	res := &restoreResult{writers: d.MarkReauth()}
	if current != nil {
		now := c.e.now()
		if err := store.BackupBlob(current, filepath.Join(dir, "backup"), math.MaxInt, now); err != nil {
			return nil, fmt.Errorf("keep the current store under backup/: %w", err)
		}
		res.kept = filepath.Join(dir, "backup", store.BackupName(now))
	}
	if err := c.save(path, d, pass); err != nil && !errors.Is(err, store.ErrNotSynced) && !errors.Is(err, store.ErrCounterNotSaved) {
		return nil, err
	} else if err != nil {
		fmt.Fprintf(c.e.stderr, "credenza: warning: %s\n", oneLine(err))
	}
	res.auditErr = auditRestore(filepath.Join(dir, "audit.log"), audit.Event{
		Event:    "restore",
		Actor:    service.OwnerPrincipal.Name,
		Decision: "allow",
		Reason:   fmt.Sprintf("restore writers=%d generation=%d", res.writers, d.Generation),
	})
	return res, nil
}

// auditRestore appends ev to the audit log at path.
func auditRestore(path string, ev audit.Event) error {
	log, err := audit.Open(path)
	if err != nil {
		return err
	}
	if err := log.Write(ev); err != nil {
		log.Close()
		return err
	}
	return log.Close()
}

// staleText is the warning for a store whose restore counter did not
// match (store.LoadChecked), with writers writers now marked.
func staleText(stale string, writers int) string {
	return fmt.Sprintf("the store's restore counter is %s (a copy put back by other means than credenza restore, or a lost counter file); %d writer(s) need credenza client rekey before they write again", stale, writers)
}

// staleEvent is the audit event of a store whose restore counter did not
// match: a "restore" deny without an actor.
func staleEvent(stale string, writers int) audit.Event {
	return audit.Event{Event: "restore", Decision: "deny", Reason: fmt.Sprintf("counter-%s writers=%d", stale, writers)}
}
