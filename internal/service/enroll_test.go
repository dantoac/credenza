// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/client"
)

func TestEnrollPendingBounded(t *testing.T) {
	e := newEnv(t)
	addr := netip.MustParseAddr("192.0.2.20")
	first := newKey(t)
	fp, err := e.svc.Enroll(first, addr)
	if err != nil {
		t.Fatal(err)
	}
	for range MaxPending - 1 {
		if _, err := e.svc.Enroll(newKey(t), addr); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Enroll(newKey(t), addr); !errors.Is(err, ErrConflict) {
		t.Fatalf("enroll beyond MaxPending: %v, want ErrConflict", err)
	}
	// A second enroll of a pending key refreshes it instead of adding.
	e.clock.Add(time.Minute)
	if again, err := e.svc.Enroll(first, netip.MustParseAddr("192.0.2.21")); err != nil || again != fp {
		t.Fatalf("re-enroll: %s %v", again, err)
	}
	if n := len(e.svc.Pending()); n != MaxPending {
		t.Fatalf("pending %d, want %d", n, MaxPending)
	}
	ev := e.lastEvent(t, "enroll")
	if ev.Addr != "192.0.2.21" || ev.Decision != "allow" {
		t.Fatalf("audit %+v", ev)
	}
	// The others expire; the refreshed one lives a minute longer.
	e.clock.Add(PendingTTL - time.Minute)
	p := e.svc.Pending()
	if len(p) != 1 || p[0].Fingerprint != fp || p[0].Addr != netip.MustParseAddr("192.0.2.21") {
		t.Fatalf("pending after expiry %+v, want only the refreshed key", p)
	}
	e.clock.Add(time.Minute)
	if len(e.svc.Pending()) != 0 {
		t.Fatal("pending key outlived PendingTTL")
	}
	if _, _, ok := e.svc.KeyFor(fp); ok {
		t.Fatal("KeyFor returned an expired pending key")
	}
	if _, err := e.svc.Enroll(newKey(t), addr); err != nil {
		t.Fatalf("enroll after expiry: %v", err)
	}
}

func TestEnrollRejectsBadKey(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.Enroll(make([]byte, 5), netip.MustParseAddr("192.0.2.20")); !errors.Is(err, ErrUsage) {
		t.Fatalf("short key: %v, want ErrUsage", err)
	}
}

func (e *env) count(t *testing.T, event, decision string) int {
	t.Helper()
	n := 0
	for _, ev := range e.events(t) {
		if ev.Event == event && ev.Decision == decision {
			n++
		}
	}
	return n
}

func TestEnrollAuditBounded(t *testing.T) {
	e := newEnv(t)
	addr := netip.MustParseAddr("192.0.2.20")
	first := newKey(t)
	fp, err := e.svc.Enroll(first, addr)
	if err != nil {
		t.Fatal(err)
	}
	// The same key from the same address refreshes without a new line.
	for range 5 {
		if _, err := e.svc.Enroll(first, addr); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(t, "enroll", "allow"); n != 1 {
		t.Fatalf("%d allow lines after re-enrolls from one address, want 1", n)
	}
	// From another address it is written again.
	if _, err := e.svc.Enroll(first, netip.MustParseAddr("192.0.2.21")); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "enroll", "allow"); n != 2 {
		t.Fatalf("%d allow lines after a new address, want 2", n)
	}
	for range MaxPending - 1 {
		if _, err := e.svc.Enroll(newKey(t), addr); err != nil {
			t.Fatal(err)
		}
	}
	for range 5 {
		if _, err := e.svc.Enroll(newKey(t), addr); !errors.Is(err, ErrConflict) {
			t.Fatalf("enroll when full: %v, want ErrConflict", err)
		}
	}
	if n := e.count(t, "enroll", "deny"); n != 1 {
		t.Fatalf("%d deny lines while full, want 1", n)
	}
	if ev := e.lastEvent(t, "enroll"); ev.Reason != "full" || ev.Decision != "deny" {
		t.Fatalf("audit %+v, want deny reason full", ev)
	}
	// Below the bound again, the next time it fills writes one more deny.
	if err := e.svc.ClientApprove(OwnerPrincipal, "laptop-2", fp, client.Spec{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Enroll(newKey(t), addr); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		e.svc.Enroll(newKey(t), addr)
	}
	if n := e.count(t, "enroll", "deny"); n != 2 {
		t.Fatalf("%d deny lines after full twice, want 2", n)
	}
}
