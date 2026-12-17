// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The restore counter of a store lives in two places: Data.Counter inside
// the encrypted file and a small plain file next to it (CounterPath). Every
// save of the store writes the same new value to both, the store first.
// A copy of the store put back by other means than credenza restore
// carries the value of its own time, older than the file's, so the two
// differ. LoadChecked then marks
// every writer for reauthorization, as a backup copy is marked (see
// Writer); credenza restore does the same on purpose. The value is not a
// secret and gives nothing to whoever reads it.
//
// Reasons LoadChecked gives for a store whose counter does not match:
const (
	// CounterMissing: there is no counter file. A fresh credenza init
	// writes one, so this is an upgrade from data version 3, a store
	// written before the counter existed, or a lost file.
	CounterMissing = "missing"
	// CounterDiffers: the file and the store hold different values.
	CounterDiffers = "differs"
	// CounterInvalid: the file does not hold one decimal number.
	CounterInvalid = "invalid"
)

// ErrCounterNotSaved is matched (errors.Is) by the error of Save, and of
// state.State.ApplyGen, when the store was replaced but its counter file
// was not: the change is on disk, and the next load finds the counter
// different and marks every writer for reauthorization.
var ErrCounterNotSaved = errors.New("store saved, but its restore counter was not")

// maxCounterFile bounds what ReadCounter reads; a uint64 needs at most
// 20 digits and a newline.
const maxCounterFile = 32

// CounterPath returns the path of the counter file of the store at path.
func CounterPath(path string) string {
	return path + ".counter"
}

// ReadCounter returns the value of the counter file of the store at path.
// ok is false when there is no file. A file that is not one decimal
// number, optionally followed by a newline, is an error wrapping
// errInvalidCounter; NextCounter and LoadChecked treat it as stale.
func ReadCounter(path string) (n uint64, ok bool, err error) {
	f, err := os.Open(CounterPath(path))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCounterFile+1))
	if err != nil {
		return 0, false, err
	}
	text := bytes.TrimSuffix(raw, []byte("\n"))
	if len(raw) > maxCounterFile || len(text) == 0 || text[0] < '0' || text[0] > '9' {
		return 0, false, errInvalidCounter
	}
	n, err = strconv.ParseUint(string(text), 10, 64)
	if err != nil {
		return 0, false, errInvalidCounter
	}
	return n, true, nil
}

var errInvalidCounter = errors.New("restore counter file does not hold a number")

// WriteCounter replaces the counter file of the store at path atomically
// with a 0600 file holding n: a temporary file in the same directory,
// synced, renamed into place, then the directory synced.
func WriteCounter(path string, n uint64) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".counter-*")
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
	if _, err = f.WriteString(strconv.FormatUint(n, 10) + "\n"); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, CounterPath(path)); err != nil {
		return err
	}
	return syncDir(dir)
}

// NextCounter returns the restore counter the next save of d at path
// carries: one more than the larger of d.Counter and the counter file,
// and at least now in Unix milliseconds. The floor keeps a value from
// coming back after the file is lost and the store is an old copy: no
// earlier save can have used a value above its own time, or above the
// value before it plus one. A counter file that cannot be read counts as
// 0; the load before the save has already failed closed on it.
func NextCounter(path string, d *Data, now time.Time) (uint64, error) {
	file, _, err := ReadCounter(path)
	if err != nil && !errors.Is(err, errInvalidCounter) {
		return 0, err
	}
	return max(max(d.Counter, file)+1, uint64(max(now.UnixMilli(), 0))), nil
}

// LoadChecked is Load that also compares the store's restore counter with
// its counter file. When the file is missing, invalid or holds another
// value, every writer of the returned data is marked for reauthorization
// (see MarkReauth) and stale names why (CounterMissing, CounterInvalid or
// CounterDiffers); the files are not changed, the next save writes both.
// stale is "" when they match. An error reading the counter file other
// than its absence is returned as an error.
func LoadChecked(path, passphrase string) (d *Data, stale string, err error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	d, err = Open(blob, passphrase)
	if err != nil {
		return nil, "", err
	}
	n, ok, err := ReadCounter(path)
	switch {
	case errors.Is(err, errInvalidCounter):
		stale = CounterInvalid
	case err != nil:
		return nil, "", fmt.Errorf("read the restore counter: %w", err)
	case !ok:
		stale = CounterMissing
	case n != d.Counter:
		stale = CounterDiffers
	}
	if stale != "" {
		d.MarkReauth()
	}
	return d, stale, nil
}

// MarkReauth marks every writer of d for reauthorization and returns how
// many there are. Epochs, the generation and the rest of d are kept.
func (d *Data) MarkReauth() int {
	for name, w := range d.Writers {
		w.Reauth = true
		d.Writers[name] = w
	}
	return len(d.Writers)
}
