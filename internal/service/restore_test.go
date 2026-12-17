// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/policy"
)

// TestCopiedStoreRefusesOldWriter is scenario B of the review: a copy of
// store.enc itself, which carries no reauthorization mark, is taken; the
// owner replaces the writer's key; the copy is put back by other means
// than credenza restore. The old key, generation and epoch match the
// copy and still give no authority: the restore counter differs.
func TestCopiedStoreRefusesOldWriter(t *testing.T) {
	e := newEnv(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(e.auditPath), "store.enc")
	copied, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := signed(e, "backend")
	plan := precondition(e, as("backend"))

	fp, err := e.svc.Enroll(newKey(t), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientRekey(OwnerPrincipal, "backend", fp); err != nil {
		t.Fatal(err)
	}

	restoreStore(t, e, copied)
	if signed(e, "backend").SignedBy != oldKey.SignedBy || precondition(e, as("backend")).WriterEpoch != plan.WriterEpoch {
		t.Fatal("the copy does not hold the old key and epoch; the test proves nothing")
	}
	_, err = e.svc.ApplySnapshot(oldKey, SnapshotRequest{
		Precondition: plan, Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{}, PlanHash: examplePlan,
	})
	if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "reauthoriz") {
		t.Fatalf("the old writer on a copied store: %v, want a reauthorization refusal", err)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; !ok {
		t.Fatal("the refused plan changed the store")
	}

	// The owner's reauthorization ends it, as after any restore.
	fp, err = e.svc.Enroll(newKey(t), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientRekey(OwnerPrincipal, "backend", fp); err != nil {
		t.Fatal(err)
	}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil {
		t.Fatalf("apply after reauthorization: %v", err)
	}
}
