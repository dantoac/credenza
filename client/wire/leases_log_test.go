// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// newTokenValue returns a random stand-in for a surrogate token, made at
// run time so no token lives in the source.
func newTokenValue(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "tok_" + hex.EncodeToString(b)
}

// TestWireLeaseHidesTokensFromSlog: a slog JSON handler encodes a value
// with encoding/json unless it has a LogValue, and the JSON form of a
// Token carries its value.
func TestWireLeaseHidesTokensFromSlog(t *testing.T) {
	value := newTokenValue(t)
	metaValue := newTokenValue(t)
	tok := Token{Env: "EXAMPLE_TOKEN", Value: value, Type: "bearer", Profile: "default", Meta: map[string]string{"hint": metaValue}}
	lease := Lease{
		ID:         "ls_example",
		Expires:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Tokens:     []Token{tok},
		Unset:      []string{"OTHER_TOKEN"},
		LocalLogin: []string{},
	}
	for name, v := range map[string]any{"Token": tok, "*Token": &tok, "Lease": lease, "*Lease": &lease} {
		for _, format := range []string{"json", "text"} {
			var buf bytes.Buffer
			var h slog.Handler = slog.NewJSONHandler(&buf, nil)
			if format == "text" {
				h = slog.NewTextHandler(&buf, nil)
			}
			slog.New(h).Info("minted", "lease", v)
			out := buf.String()
			if strings.Contains(out, value) {
				t.Fatalf("slog %s of a %s prints the token value: %s", format, name, out)
			}
			if strings.Contains(out, metaValue) {
				t.Fatalf("slog %s of a %s prints the token metadata: %s", format, name, out)
			}
			if !strings.Contains(out, "EXAMPLE_TOKEN") {
				t.Fatalf("slog %s of a %s does not name the variable: %s", format, name, out)
			}
			if strings.Contains(name, "Lease") && !strings.Contains(out, "ls_example") {
				t.Fatalf("slog %s of a %s does not name the lease: %s", format, name, out)
			}
		}
	}
}
