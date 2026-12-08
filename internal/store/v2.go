// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// The credenza 2 store has the same layout as the current one with magic
// "FBST", format version 1 and data version 1. It is only read, by
// credenza migrate.
const (
	magicV2         = "FBST"
	formatVersionV2 = 1
	dataVersionV2   = 1
)

// DataV2 is the plaintext content of a credenza 2 store.
type DataV2 struct {
	Version int               `json:"version"` // 1
	Secrets map[string]string `json:"secrets"`
	CA      *CA               `json:"ca,omitempty"`
}

// LoadV2 reads and decrypts the credenza 2 store at path. Any
// authentication failure returns ErrWrongPassphrase.
func LoadV2(path, passphrase string) (*DataV2, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(blob) >= len(magicV2) && string(blob[:len(magicV2)]) != magicV2 {
		return nil, errors.New("not a credenza 2 store file")
	}
	plain, err := open(blob, magicV2, formatVersionV2, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	var d DataV2
	if err := json.Unmarshal(plain, &d); err != nil {
		// The cause text could quote plaintext bytes.
		return nil, errors.New("cannot decode credenza 2 store data")
	}
	if d.Version != dataVersionV2 {
		return nil, fmt.Errorf("unsupported credenza 2 store data version %d", d.Version)
	}
	if d.Secrets == nil {
		d.Secrets = map[string]string{}
	}
	return &d, nil
}
