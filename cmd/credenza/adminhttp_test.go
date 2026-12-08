// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
	"testing"
)

// TestClearingBody: the marshalled request body, which may hold a secret
// value, is zeroed once the transport closes it.
func TestClearingBody(t *testing.T) {
	raw := []byte(`{"value":"EXAMPLE-NOT-A-SECRET-1"}`)
	b := newClearingBody(raw)
	got, err := io.ReadAll(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"value":"EXAMPLE-NOT-A-SECRET-1"}` {
		t.Fatalf("read %q", got)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Fatal("body not cleared after Close")
	}
}
