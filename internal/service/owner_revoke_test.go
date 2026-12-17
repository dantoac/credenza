// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"slices"
	"testing"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/store"
)

// withSecondMinter adds laptop-2, a client that mints laptop-dev for
// itself, and lets laptop mint shared.
func withSecondMinter(t *testing.T) func(d *store.Data) {
	return func(d *store.Data) {
		d.Clients["laptop-2"] = client.Client{
			Key: keyString(newKey(t)), ProxySecret: proxySecret(t), Perms: []client.Perm{client.Mint, client.Proxy},
			Mint: []string{"laptop-dev"}, DefaultScope: "laptop-dev", CreatedBy: "owner",
		}
		d.Writers["laptop-2"] = store.Writer{Epoch: 1}
		l := d.Clients["laptop"]
		l.Mint = append(l.Mint, "shared")
		d.Clients["laptop"] = l
	}
}

// revokeEvents are the revoke events of e, in order.
func revokeEvents(t *testing.T, e *env) []audit.Event {
	t.Helper()
	var out []audit.Event
	for _, ev := range e.events(t) {
		if ev.Event == "revoke" {
			out = append(out, ev)
		}
	}
	return out
}

func mintFor(t *testing.T, e *env, name, scope string) string {
	t.Helper()
	res, err := e.svc.Mint(as(name), MintRequest{Scope: scope, Presenters: []string{name}})
	if err != nil {
		t.Fatalf("mint %s by %s: %v", scope, name, err)
	}
	return res.Lease
}

func leaseIDs(infos []LeaseRef) []string {
	var out []string
	for _, l := range infos {
		out = append(out, l.Lease)
	}
	return out
}

// TestOwnerRevokeLeaseByID: the owner revokes a lease of any client by
// its id; its tokens stop at once, the revocation is audited as the
// owner with the lease, its scope and its client, and the other leases
// stay.
func TestOwnerRevokeLeaseByID(t *testing.T) {
	e := newEnvWith(t, withSecondMinter(t))
	a := mintFor(t, e, "laptop", "laptop-dev")
	b := mintFor(t, e, "laptop-2", "laptop-dev")

	ref, err := e.svc.OwnerRevoke(OwnerPrincipal, b)
	if err != nil {
		t.Fatal(err)
	}
	if ref != (LeaseRef{Lease: b, Scope: "laptop-dev", Client: "laptop-2"}) {
		t.Fatalf("revoked %+v, want lease %s of laptop-2 on laptop-dev", ref, b)
	}
	if got := e.svc.Leases(as("laptop-2")); len(got) != 0 {
		t.Fatalf("laptop-2 leases after the owner revoke: %+v", got)
	}
	if got := e.svc.Leases(as("laptop")); len(got) != 1 || got[0].Lease != a {
		t.Fatalf("laptop leases %+v, want %s untouched", got, a)
	}
	evs := revokeEvents(t, e)
	want := audit.Event{Event: "revoke", Actor: "owner", Lease: b, Scope: "laptop-dev", Decision: "allow", Reason: "by-id client=laptop-2"}
	if len(evs) != 1 || !sameEvent(evs[0], want) {
		t.Fatalf("revoke audit %+v, want %+v", evs, want)
	}
}

// TestOwnerRevokeUnknownLeaseIsNotFound: an unknown id, and one already
// revoked, are a clear ErrNotFound that names the lease; nothing is
// audited.
func TestOwnerRevokeUnknownLeaseIsNotFound(t *testing.T) {
	e := newEnv(t)
	id := mintFor(t, e, "laptop", "laptop-dev")
	if _, err := e.svc.OwnerRevoke(OwnerPrincipal, id); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{id, "ls_unknown"} {
		_, err := e.svc.OwnerRevoke(OwnerPrincipal, l)
		if !errors.Is(err, ErrNotFound) || err.Error() != `not found: no live lease "`+l+`"` {
			t.Fatalf("OwnerRevoke(%s): %v, want not found naming the lease", l, err)
		}
	}
	if evs := revokeEvents(t, e); len(evs) != 1 {
		t.Fatalf("revoke audit %+v, want only the first revocation", evs)
	}
}

// TestOwnerRevokeScope: the owner revokes every live lease minted from a
// scope, of every client, each with its own audit line; leases of other
// scopes stay. A second call, or a scope without leases or unknown,
// revokes nothing and is not an error.
func TestOwnerRevokeScope(t *testing.T) {
	e := newEnvWith(t, withSecondMinter(t))
	a := mintFor(t, e, "laptop", "laptop-dev")
	b := mintFor(t, e, "laptop-2", "laptop-dev")
	other := mintFor(t, e, "laptop", "shared")

	res, err := e.svc.OwnerRevokeScope(OwnerPrincipal, "laptop-dev")
	if err != nil {
		t.Fatal(err)
	}
	got := leaseIDs(res.Revoked)
	want := []string{a, b}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("revoked %v, want %v sorted", got, want)
	}
	if l := e.svc.Leases(as("laptop")); len(l) != 1 || l[0].Lease != other {
		t.Fatalf("laptop leases %+v, want only %s on shared", l, other)
	}
	if l := e.svc.Leases(as("laptop-2")); len(l) != 0 {
		t.Fatalf("laptop-2 leases %+v, want none", l)
	}
	evs := revokeEvents(t, e)
	if len(evs) != 2 {
		t.Fatalf("revoke audit %+v, want one line per lease", evs)
	}
	owners := map[string]string{a: "laptop", b: "laptop-2"}
	for _, ev := range evs {
		w := audit.Event{Event: "revoke", Actor: "owner", Lease: ev.Lease, Scope: "laptop-dev", Decision: "allow", Reason: "by-scope client=" + owners[ev.Lease]}
		if owners[ev.Lease] == "" || !sameEvent(ev, w) {
			t.Fatalf("revoke audit %+v, want %+v", ev, w)
		}
	}

	for _, sc := range []string{"laptop-dev", "pool/none", "no-such-scope"} {
		res, err := e.svc.OwnerRevokeScope(OwnerPrincipal, sc)
		if err != nil || len(res.Revoked) != 0 {
			t.Fatalf("OwnerRevokeScope(%s) again: %+v %v, want nothing revoked and no error", sc, res, err)
		}
	}
	if evs := revokeEvents(t, e); len(evs) != 2 {
		t.Fatalf("revoke audit after the idempotent calls %+v, want 2 lines", evs)
	}
}

// TestOwnerRevokeScopeInvalidName: a name that cannot be a scope is
// ErrUsage and is not quoted.
func TestOwnerRevokeScopeInvalidName(t *testing.T) {
	e := newEnv(t)
	for _, sc := range []string{"", "a/b/c/d/e", "bad name", "../x"} {
		_, err := e.svc.OwnerRevokeScope(OwnerPrincipal, sc)
		if !errors.Is(err, ErrUsage) {
			t.Fatalf("OwnerRevokeScope(%q): %v, want ErrUsage", sc, err)
		}
	}
}

// TestOwnerRevokeOnlyOwner: a client principal cannot use the owner
// revocations, even for its own lease.
func TestOwnerRevokeOnlyOwner(t *testing.T) {
	e := newEnv(t)
	id := mintFor(t, e, "laptop", "laptop-dev")
	if _, err := e.svc.OwnerRevoke(as("laptop"), id); !errors.Is(err, ErrForbidden) {
		t.Fatalf("OwnerRevoke as laptop: %v, want ErrForbidden", err)
	}
	if _, err := e.svc.OwnerRevokeScope(as("laptop"), "laptop-dev"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("OwnerRevokeScope as laptop: %v, want ErrForbidden", err)
	}
	if l := e.svc.Leases(as("laptop")); len(l) != 1 {
		t.Fatalf("laptop leases %+v, want the lease untouched", l)
	}
}

// sameEvent compares ev with want, ignoring the time.
func sameEvent(ev, want audit.Event) bool {
	ev.Time = want.Time
	return ev == want
}
