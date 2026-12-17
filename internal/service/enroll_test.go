// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
)

func TestEnrollPendingBounded(t *testing.T) {
	e := newEnv(t)
	addr := netip.MustParseAddr("192.0.2.20")
	first := newKey(t)
	fp, err := e.svc.Enroll(first, addr)
	if err != nil {
		t.Fatal(err)
	}
	for i := range MaxPending - 1 {
		if _, err := e.svc.Enroll(newKey(t), source(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.Enroll(newKey(t), source(100)); !errors.Is(err, ErrConflict) {
		t.Fatalf("enroll beyond MaxPending: %v, want ErrConflict", err)
	}
	// A second enroll of a pending key, from any address, changes
	// nothing: it keeps its first address and its first time.
	e.clock.Add(time.Minute)
	if again, err := e.svc.Enroll(first, netip.MustParseAddr("192.0.2.21")); err != nil || again != fp {
		t.Fatalf("re-enroll: %s %v", again, err)
	}
	if n := len(e.svc.Pending()); n != MaxPending {
		t.Fatalf("pending %d, want %d", n, MaxPending)
	}
	var got PendingInfo
	for _, pi := range e.svc.Pending() {
		if pi.Fingerprint == fp {
			got = pi
		}
	}
	if got.Addr != addr || !got.Since.Equal(e.clock.Now().Add(-time.Minute)) {
		t.Fatalf("pending %+v, want its first address and time", got)
	}
	// A re-enroll never extends the expiry: all expire together.
	e.clock.Add(PendingTTL - time.Minute)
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

// source returns a distinct documentation address for each i, so the
// per-source bound does not apply.
func source(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})
}

func TestEnrollPendingPerSource(t *testing.T) {
	e := newEnv(t)
	v4 := netip.MustParseAddr("192.0.2.20")
	var fps []string
	for range MaxPendingPerSource {
		fp, err := e.svc.Enroll(newKey(t), v4)
		if err != nil {
			t.Fatal(err)
		}
		fps = append(fps, fp)
	}
	for range 4 {
		if _, err := e.svc.Enroll(newKey(t), v4); !errors.Is(err, ErrConflict) {
			t.Fatalf("enroll over the per-source bound: %v, want ErrConflict", err)
		}
	}
	if n := e.count(t, "enroll", "deny"); n != 1 {
		t.Fatalf("%d deny lines for one source over its bound, want 1", n)
	}
	if ev := e.lastEvent(t, "enroll"); ev.Reason != "source" || ev.Addr != v4.String() {
		t.Fatalf("audit %+v, want deny reason source with the address", ev)
	}
	// Another IPv4 address is another source.
	if _, err := e.svc.Enroll(newKey(t), netip.MustParseAddr("192.0.2.21")); err != nil {
		t.Fatalf("other address: %v", err)
	}
	// One IPv6 /64 is one source.
	for i, a := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"} {
		_, err := e.svc.Enroll(newKey(t), netip.MustParseAddr(a))
		if i < MaxPendingPerSource && err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		if i == MaxPendingPerSource && !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: %v, want ErrConflict for the same /64", a, err)
		}
	}
	// Below the bound again, the source may enroll and a later refusal
	// writes one more deny.
	if err := e.svc.ClientApprove(OwnerPrincipal, "laptop-2", fps[0], client.Spec{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Enroll(newKey(t), v4); err != nil {
		t.Fatalf("after approval: %v", err)
	}
	e.svc.Enroll(newKey(t), v4)
	if n := e.count(t, "enroll", "deny"); n != 3 {
		t.Fatalf("%d deny lines, want 3 (v4 twice, the /64 once)", n)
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
	// The same key from the same address writes no new line.
	for range 5 {
		if _, err := e.svc.Enroll(first, addr); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(t, "enroll", "allow"); n != 1 {
		t.Fatalf("%d allow lines after re-enrolls from one address, want 1", n)
	}
	// Alternating addresses writes nothing either.
	for _, a := range []string{"192.0.2.21", "198.51.100.7", "192.0.2.21"} {
		if _, err := e.svc.Enroll(first, netip.MustParseAddr(a)); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.count(t, "enroll", "allow"); n != 1 {
		t.Fatalf("%d allow lines after re-enrolls from other addresses, want 1", n)
	}
	for i := range MaxPending - 1 {
		if _, err := e.svc.Enroll(newKey(t), source(i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		if _, err := e.svc.Enroll(newKey(t), source(100+i)); !errors.Is(err, ErrConflict) {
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
	for i := range 3 {
		e.svc.Enroll(newKey(t), source(110+i))
	}
	if n := e.count(t, "enroll", "deny"); n != 2 {
		t.Fatalf("%d deny lines after full twice, want 2", n)
	}
}
