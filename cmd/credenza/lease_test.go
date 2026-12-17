// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/audit"
)

// mintID mints a lease of scope for the client itself and returns its id.
func (c *apiClient) mintID(t *testing.T, scope string) string {
	t.Helper()
	code, out := c.do(t, "POST", "/v1/leases", map[string]any{"scope": scope})
	if code != http.StatusOK {
		t.Fatalf("lease %s as %s: status %d, body %s", scope, c.name, code, out)
	}
	var res struct {
		Lease string `json:"lease"`
	}
	if err := json.Unmarshal(out, &res); err != nil || res.Lease == "" {
		t.Fatalf("lease %s: body %s (%v)", scope, out, err)
	}
	return res.Lease
}

// liveLeases are the ids of the client's live leases.
func (c *apiClient) liveLeases(t *testing.T) []string {
	t.Helper()
	code, out := c.do(t, "GET", "/v1/leases", nil)
	if code != http.StatusOK {
		t.Fatalf("leases as %s: status %d, body %s", c.name, code, out)
	}
	var res []struct {
		Lease string `json:"lease"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("leases: %s (%v)", out, err)
	}
	var ids []string
	for _, l := range res {
		ids = append(ids, l.Lease)
	}
	return ids
}

// revokeAudit are the revoke events in the audit log of dir.
func revokeAudit(t *testing.T, dir string) []audit.Event {
	t.Helper()
	var out []audit.Event
	for line := range strings.SplitSeq(strings.TrimSpace(readFile(t, filepath.Join(dir, "audit.log"))), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Event == "revoke" {
			out = append(out, ev)
		}
	}
	return out
}

// TestLeaseRevokeByID: credenza lease revoke <id> ends a live lease of
// any client through the admin socket; the second time, and for an
// unknown id, it fails with a not-found message that names the lease.
func TestLeaseRevokeByID(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	laptop := s.enroll(t, "laptop", laptopSpec)
	keep := laptop.mintID(t, "laptop-dev")
	id := laptop.mintID(t, "laptop-dev")

	f := credenzaIn(t, 0, "", "lease", "revoke", "-dir", dir, id)
	if want := "credenza: lease " + id + " of laptop on laptop-dev revoked\n"; f.errb.String() != want {
		t.Fatalf("stderr %q, want %q", f.errb, want)
	}
	if got := laptop.liveLeases(t); !slices.Equal(got, []string{keep}) {
		t.Fatalf("live leases %v, want only %s", got, keep)
	}
	unknown := "ls_" + strings.Repeat("A", 22)
	for _, l := range []string{id, unknown} {
		f := credenzaIn(t, 1, "", "lease", "revoke", "-dir", dir, l)
		assertOneLine(t, f.errb.String())
		if want := "credenza: not found: no live lease \"" + l + "\"\n"; f.errb.String() != want {
			t.Fatalf("revoke %s: stderr %q, want %q", l, f.errb, want)
		}
	}
	evs := revokeAudit(t, dir)
	if len(evs) != 1 || evs[0].Actor != "owner" || evs[0].Lease != id || evs[0].Scope != "laptop-dev" ||
		evs[0].Decision != "allow" || evs[0].Reason != "by-id client=laptop" {
		t.Fatalf("revoke audit %+v, want one owner by-id line for %s", evs, id)
	}
}

// TestLeaseRevokeByScope: credenza lease revoke -scope <name> (also
// spelled --scope) ends every live lease of the scope, of every client,
// prints one line per lease and audits each; again, or for a scope with
// no leases, it revokes nothing and exits 0.
func TestLeaseRevokeByScope(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	a := s.enroll(t, "laptop", laptopSpec)
	b := s.enroll(t, "laptop-2", laptopSpec)
	ids := []string{a.mintID(t, "laptop-dev"), b.mintID(t, "laptop-dev")}

	f := credenzaIn(t, 0, "", "lease", "revoke", "-dir", dir, "--scope", "laptop-dev")
	if want := "credenza: scope laptop-dev: 2 lease(s) revoked\n"; f.errb.String() != want {
		t.Fatalf("stderr %q, want %q", f.errb, want)
	}
	lines := strings.Split(strings.TrimSpace(f.out.String()), "\n")
	if len(lines) != 3 || strings.Fields(lines[0])[0] != "LEASE" {
		t.Fatalf("stdout %q, want a header and two leases", f.out)
	}
	for i, c := range []string{"laptop", "laptop-2"} {
		if !strings.Contains(f.out.String(), ids[i]) || !strings.Contains(f.out.String(), c) {
			t.Fatalf("stdout %q does not list %s of %s", f.out, ids[i], c)
		}
	}
	if got := append(a.liveLeases(t), b.liveLeases(t)...); len(got) != 0 {
		t.Fatalf("live leases after the scope revoke: %v", got)
	}
	if evs := revokeAudit(t, dir); len(evs) != 2 {
		t.Fatalf("revoke audit %+v, want one line per lease", evs)
	}
	for _, sc := range []string{"laptop-dev", "no-such-scope"} {
		f := credenzaIn(t, 0, "", "lease", "revoke", "-dir", dir, "-scope", sc)
		if want := "credenza: scope " + sc + ": 0 lease(s) revoked\n"; f.errb.String() != want || f.out.Len() != 0 {
			t.Fatalf("scope revoke of %s again: stdout %q stderr %q, want %q", sc, f.out, f.errb, want)
		}
	}
	if evs := revokeAudit(t, dir); len(evs) != 2 {
		t.Fatalf("revoke audit %+v after the idempotent calls, want 2 lines", evs)
	}
}

// TestLeaseRevokeUsage: a missing or invalid argument is a usage error
// before the admin socket is asked; the bad value is not quoted.
func TestLeaseRevokeUsage(t *testing.T) {
	dir := initStore(t)
	for _, args := range [][]string{
		{"lease"},
		{"lease", "frob"},
		{"lease", "revoke", "-dir", dir},
		{"lease", "revoke", "-dir", dir, "ls_a", "ls_b"},
		{"lease", "revoke", "-dir", dir, "-scope", "laptop-dev", "ls_" + strings.Repeat("A", 22)},
		{"lease", "revoke", "-dir", dir, "-scope", "bad name"},
		{"lease", "revoke", "-dir", dir, "-scope", ""},
		{"lease", "revoke", "-dir", dir, "EXAMPLE-NOT-A-LEASE"},
		{"lease", "revoke", "-dir", dir, "ls_short"},
	} {
		f := fakeEnv()
		if got := f.run(t, args...); got != 2 {
			t.Fatalf("%v: exit %d, want 2; stderr %q", args, got, f.errb)
		}
		got := f.errb.String()
		assertOneLine(t, got)
		if !strings.Contains(got, "usage: credenza lease") || strings.Contains(got, "EXAMPLE-NOT-A-LEASE") || strings.Contains(got, "bad name") {
			t.Fatalf("%v: stderr %q", args, got)
		}
	}
}

// TestLeaseRevokeNeedsServe: without a serve the owner verb says so.
func TestLeaseRevokeNeedsServe(t *testing.T) {
	dir := initStore(t)
	f := credenzaIn(t, 1, "", "lease", "revoke", "-dir", dir, "-scope", "laptop-dev")
	if !strings.Contains(f.errb.String(), "credenza is not running") {
		t.Fatalf("stderr %q", f.errb)
	}
}
