// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const backupTimeFormat = "20060102T150405.000000000Z"

// Backup copies the store file at storePath to
// dir/store-<now in UTC>.enc (0600), creating dir with mode 0700 if needed
// and removing group and other access from an existing dir. The copy is
// written to a temporary file and renamed into place; only then are the
// oldest other copies removed, in name order, so that keep copies remain
// counting the one just written.
func Backup(storePath, dir string, keep int, now time.Time) error {
	blob, err := os.ReadFile(storePath)
	if err != nil {
		return err
	}
	return BackupBlob(blob, dir, keep, now)
}

// BackupBlob writes blob, a sealed store, as Backup writes its copy.
func BackupBlob(blob []byte, dir string, keep int, now time.Time) (err error) {
	if keep < 1 {
		return fmt.Errorf("backup keep %d must be at least 1", keep)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// An existing dir loses any group and other access; the owner's bits
	// are kept, so a dir the owner made read-only stays read-only.
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		if err := os.Chmod(dir, perm&^0o077); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".backup-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(blob); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	name := BackupName(now)
	if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("backup written, but syncing %s failed: %w", dir, err)
	}
	return prune(dir, name, keep)
}

// BackupName is the file name of a backup copy made at now.
func BackupName(now time.Time) string {
	return "store-" + now.UTC().Format(backupTimeFormat) + ".enc"
}

// prune removes the oldest store-*.enc files in dir other than current,
// leaving keep copies in total counting current.
func prune(dir, current string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if n != current && e.Type().IsRegular() && strings.HasPrefix(n, "store-") && strings.HasSuffix(n, ".enc") {
			names = append(names, n)
		}
	}
	others := keep - 1
	if len(names) <= others {
		return nil
	}
	slices.Sort(names)
	var errs []error
	for _, n := range names[:len(names)-others] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
