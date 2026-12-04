// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// sealV2 reproduces the credenza 2 Seal: magic "FBST", format version 1 and
// a JSON payload {"version":1,"secrets":{...},"ca":{...}}.
func sealV2(t *testing.T, d *DataV2, passphrase string, iter int) []byte {
	t.Helper()
	plain, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, headerSize, headerSize+len(plain)+tagSize)
	copy(header, "FBST")
	header[4] = 1
	binary.BigEndian.PutUint32(header[5:9], uint32(iter))
	salt, nonce := header[9:25], header[25:37]
	if _, err := rand.Read(header[9:37]); err != nil {
		t.Fatal(err)
	}
	aead, err := newAEAD(passphrase, salt, iter)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(header, nonce, plain, bytes.Clone(header))
}

func TestLoadV2ReadsOldStore(t *testing.T) {
	want := &DataV2{
		Version: 1,
		Secrets: map[string]string{"example": "EXAMPLE-NOT-A-SECRET"},
		CA:      &CA{CertPEM: "-----BEGIN CERTIFICATE-----\n", KeyPEM: "EXAMPLE-NOT-A-KEY"},
	}
	path := filepath.Join(t.TempDir(), "store.enc")
	if err := os.WriteFile(path, sealV2(t, want, "right passphrase", MinIterations), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadV2(path, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if got.Secrets["example"] != "EXAMPLE-NOT-A-SECRET" {
		t.Fatalf("Secrets = %v", got.Secrets)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, err := Load(path, "right passphrase"); err == nil || !strings.Contains(err.Error(), "credenza migrate") {
		t.Fatalf("Load of a v2 store: got %v, want ErrLegacy", err)
	}
}

func TestLoadV2Rejects(t *testing.T) {
	dir := t.TempDir()
	v2 := filepath.Join(dir, "v2.enc")
	if err := os.WriteFile(v2, sealV2(t, &DataV2{Version: 1}, "right passphrase", MinIterations), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadV2(v2, "wrong passphrase"); err != ErrWrongPassphrase {
		t.Fatalf("wrong passphrase: got %v", err)
	}
	d, err := LoadV2(v2, "right passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if d.Secrets == nil {
		t.Fatal("nil Secrets, want an empty map")
	}
	v3 := filepath.Join(dir, "v3.enc")
	if err := Save(v3, sampleData(), "right passphrase"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadV2(v3, "right passphrase"); err == nil || !strings.Contains(err.Error(), "not a credenza 2 store") {
		t.Fatalf("v3 store: got %v", err)
	}
	bad := filepath.Join(dir, "bad.enc")
	if err := os.WriteFile(bad, sealV2(t, &DataV2{Version: 2}, "right passphrase", MinIterations), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadV2(bad, "right passphrase"); err == nil || !strings.Contains(err.Error(), "data version 2") {
		t.Fatalf("data version 2: got %v", err)
	}
}
