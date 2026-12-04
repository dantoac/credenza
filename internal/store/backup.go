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
// dir/store-<now in UTC>.enc (0600), creating dir with mode 0700 if needed.
// The copy is written to a temporary file and renamed into place; only then
// are the oldest copies beyond keep removed, in name order.
func Backup(storePath, dir string, keep int, now time.Time) (err error) {
	if keep < 1 {
		return fmt.Errorf("backup keep %d must be at least 1", keep)
	}
	blob, err := os.ReadFile(storePath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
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
	name := "store-" + now.UTC().Format(backupTimeFormat) + ".enc"
	if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("backup written, but syncing %s failed: %w", dir, err)
	}
	return prune(dir, keep)
}

// prune removes the oldest store-*.enc files in dir beyond keep.
func prune(dir string, keep int) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if e.Type().IsRegular() && strings.HasPrefix(n, "store-") && strings.HasSuffix(n, ".enc") {
			names = append(names, n)
		}
	}
	if len(names) <= keep {
		return nil
	}
	slices.Sort(names)
	var errs []error
	for _, n := range names[:len(names)-keep] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
