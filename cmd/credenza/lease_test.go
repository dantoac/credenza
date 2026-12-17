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
	"time"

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
// spelled --scope) first marks the scope retired, then ends every live
// lease of the scope, of every client, prints one line per lease and
// audits each; a new mint of the scope is refused. Again, or for a scope
// with no leases, it revokes nothing and exits 0; a scope that does not
// exist is not marked.
func TestLeaseRevokeByScope(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	a := s.enroll(t, "laptop", laptopSpec)
	b := s.enroll(t, "laptop-2", laptopSpec)
	ids := []string{a.mintID(t, "laptop-dev"), b.mintID(t, "laptop-dev")}

	f := credenzaIn(t, 0, "", "lease", "revoke", "-dir", dir, "--scope", "laptop-dev")
	if want := "credenza: scope laptop-dev retired: 2 lease(s) revoked\n"; f.errb.String() != want {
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
	for sc, mark := range map[string]string{"laptop-dev": " retired", "no-such-scope": ""} {
		f := credenzaIn(t, 0, "", "lease", "revoke", "-dir", dir, "-scope", sc)
		if want := "credenza: scope " + sc + mark + ": 0 lease(s) revoked\n"; f.errb.String() != want || f.out.Len() != 0 {
			t.Fatalf("scope revoke of %s again: stdout %q stderr %q, want %q", sc, f.out, f.errb, want)
		}
	}
	if evs := revokeAudit(t, dir); len(evs) != 2 {
		t.Fatalf("revoke audit %+v after the idempotent calls, want 2 lines", evs)
	}
	if code, out := a.do(t, "POST", "/v1/leases", map[string]any{"scope": "laptop-dev"}); code != http.StatusForbidden {
		t.Fatalf("mint of the retired scope: status %d, body %s, want 403", code, out)
	}
	// The owner clears the mark with scope set, with the same content.
	show := credenzaIn(t, 0, "", "scope", "show", "-dir", dir, "laptop-dev")
	credenzaIn(t, 0, show.out.String(), "scope", "set", "-dir", dir, "laptop-dev")
	a.mintID(t, "laptop-dev")
}

// TestLeaseList: credenza lease list prints every live lease of every
// client, one row each, with its id, client, scope, operation id,
// creation and expiry; -json (also --json) prints the same as a JSON
// array. No token value is printed. With no lease the table is only its
// header and the JSON is [].
func TestLeaseList(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	f := credenzaIn(t, 0, "", "lease", "list", "-dir", dir)
	if got := strings.Fields(strings.TrimSpace(f.out.String())); !slices.Equal(got, []string{"LEASE", "CLIENT", "SCOPE", "OPERATION", "CREATED", "EXPIRES"}) {
		t.Fatalf("empty table %q", f.out)
	}
	if f := credenzaIn(t, 0, "", "lease", "list", "-dir", dir, "--json"); strings.TrimSpace(f.out.String()) != "[]" {
		t.Fatalf("empty json %q", f.out)
	}

	a := s.enroll(t, "laptop", laptopSpec)
	b := s.enroll(t, "laptop-2", laptopSpec)
	op := strings.Repeat("1a", 16)
	code, out := a.do(t, "POST", "/v1/leases", map[string]any{"scope": "laptop-dev", "operation_id": op})
	if code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	var minted struct {
		Lease  string `json:"lease"`
		Tokens []struct {
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(out, &minted); err != nil {
		t.Fatal(err)
	}
	other := b.mintID(t, "laptop-dev")

	f = credenzaIn(t, 0, "", "lease", "list", "-dir", dir)
	lines := strings.Split(strings.TrimSpace(f.out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("table %q, want a header and two leases", f.out)
	}
	if got := strings.Fields(lines[1]); len(got) != 6 || got[0] != minted.Lease || got[1] != "laptop" || got[2] != "laptop-dev" || got[3] != op {
		t.Fatalf("first row %q", lines[1])
	}
	if got := strings.Fields(lines[2]); len(got) != 6 || got[0] != other || got[1] != "laptop-2" || got[3] != "-" {
		t.Fatalf("second row %q", lines[2])
	}
	for _, c := range strings.Fields(lines[1])[4:] {
		if _, err := time.Parse(time.RFC3339, c); err != nil {
			t.Fatalf("time cell %q: %v", c, err)
		}
	}

	j := credenzaIn(t, 0, "", "lease", "list", "-dir", dir, "-json")
	var got []struct {
		Lease       string    `json:"lease"`
		Client      string    `json:"client"`
		Scope       string    `json:"scope"`
		OperationID string    `json:"operation_id"`
		CreatedAt   time.Time `json:"created_at"`
		Expires     time.Time `json:"expires"`
	}
	if err := json.Unmarshal(j.out.Bytes(), &got); err != nil || len(got) != 2 {
		t.Fatalf("json %q (%v)", j.out, err)
	}
	if got[0].Lease != minted.Lease || got[0].Client != "laptop" || got[0].OperationID != op || got[0].CreatedAt.IsZero() ||
		!got[0].Expires.After(got[0].CreatedAt) || got[1].Lease != other || got[1].OperationID != "" {
		t.Fatalf("json %+v", got)
	}
	for _, tk := range minted.Tokens {
		if strings.Contains(f.out.String()+j.out.String()+f.errb.String()+j.errb.String(), tk.Token) {
			t.Fatal("lease list printed a token value")
		}
	}
}

// TestLeaseListUsage: lease list takes no argument; without a serve it
// says so.
func TestLeaseListUsage(t *testing.T) {
	dir := initStore(t)
	for _, args := range [][]string{
		{"lease", "list", "-dir", dir, "laptop"},
		{"lease", "list", "-dir", dir, "-frob"},
	} {
		f := fakeEnv()
		if got := f.run(t, args...); got != 2 {
			t.Fatalf("%v: exit %d, want 2; stderr %q", args, got, f.errb)
		}
		assertOneLine(t, f.errb.String())
		if !strings.Contains(f.errb.String(), "usage: credenza lease list") {
			t.Fatalf("%v: stderr %q", args, f.errb)
		}
	}
	f := credenzaIn(t, 1, "", "lease", "list", "-dir", dir)
	if !strings.Contains(f.errb.String(), "credenza is not running") {
		t.Fatalf("stderr %q", f.errb)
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
