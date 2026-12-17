// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/state"
)

// scopeEvents are the "scope" events of e, in order.
func scopeEvents(t *testing.T, e *env) []string {
	t.Helper()
	var out []string
	for _, ev := range e.events(t) {
		if ev.Event == "scope" {
			out = append(out, ev.Scope+" "+ev.Reason+" "+ev.Diff)
		}
	}
	return out
}

// TestOwnerRevokeScopeRetiresFirst: lease revoke -scope marks the scope
// retired before it revokes its leases. The mark is saved and audited
// as a "scope" event with reason "retire" ahead of the revoke lines; a
// new mint of the scope is then refused (deny "retired"), and the
// leases of other scopes stay.
func TestOwnerRevokeScopeRetiresFirst(t *testing.T) {
	e := newEnvWith(t, withSecondMinter(t))
	mintFor(t, e, "laptop", "laptop-dev")
	mintFor(t, e, "laptop-2", "laptop-dev")
	other := mintFor(t, e, "laptop", "shared")
	gen := e.svc.State.View().Generation

	res, err := e.svc.OwnerRevokeScope(OwnerPrincipal, "laptop-dev")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Retired || len(res.Revoked) != 2 {
		t.Fatalf("result %+v, want the scope retired and 2 leases revoked", res)
	}
	d := e.svc.State.View()
	if !d.Retired["laptop-dev"] {
		t.Fatal("laptop-dev is not marked retired")
	}
	if d.Generation <= gen {
		t.Fatalf("generation %d after the mark, want above %d", d.Generation, gen)
	}
	var order []string
	for _, ev := range e.events(t) {
		switch ev.Event {
		case "scope", "revoke":
			order = append(order, ev.Event)
		}
	}
	if !slices.Equal(order, []string{"scope", "revoke", "revoke"}) {
		t.Fatalf("audit order %v, want the scope mark before the revocations", order)
	}
	ev := e.lastEvent(t, "scope")
	if ev.Actor != "owner" || ev.Scope != "laptop-dev" || ev.Decision != "allow" || ev.Reason != "retire" ||
		!strings.Contains(ev.Diff, "~ scope laptop-dev retired=true") {
		t.Fatalf("scope event %+v, want an owner allow, reason retire, with the retired diff", ev)
	}

	_, err = e.svc.Mint(as("laptop"), MintRequest{Scope: "laptop-dev", Presenters: []string{"laptop"}})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("mint after the scope revoke: %v, want ErrForbidden", err)
	}
	if ev := e.lastEvent(t, "mint"); ev.Decision != "deny" || ev.Reason != "retired" {
		t.Fatalf("mint audit %+v, want deny retired", ev)
	}
	if l := e.svc.Leases(as("laptop")); len(l) != 1 || l[0].Lease != other {
		t.Fatalf("laptop leases %+v, want only %s on shared", l, other)
	}
}

// TestOwnerRevokeScopeRetireIsIdempotent: a second revoke of a retired
// scope saves nothing more, and a scope that does not exist is not
// marked; neither is an error.
func TestOwnerRevokeScopeRetireIsIdempotent(t *testing.T) {
	e := newEnv(t)
	mintFor(t, e, "laptop", "laptop-dev")
	if _, err := e.svc.OwnerRevokeScope(OwnerPrincipal, "laptop-dev"); err != nil {
		t.Fatal(err)
	}
	gen := e.svc.State.View().Generation
	before := scopeEvents(t, e)

	res, err := e.svc.OwnerRevokeScope(OwnerPrincipal, "laptop-dev")
	if err != nil || !res.Retired || len(res.Revoked) != 0 {
		t.Fatalf("second revoke: %+v %v, want retired and nothing revoked", res, err)
	}
	res, err = e.svc.OwnerRevokeScope(OwnerPrincipal, "no-such-scope")
	if err != nil || res.Retired || len(res.Revoked) != 0 {
		t.Fatalf("revoke of an unknown scope: %+v %v, want nothing", res, err)
	}
	if d := e.svc.State.View(); d.Generation != gen || d.Retired["no-such-scope"] {
		t.Fatalf("generation %d (want %d), retired %v", d.Generation, gen, d.Retired)
	}
	if after := scopeEvents(t, e); !slices.Equal(after, before) {
		t.Fatalf("scope events %v, want %v unchanged", after, before)
	}
}

// TestOwnerRevokeScopeRefusesConcurrentMint: a mint of the scope that
// starts while lease revoke -scope saves the retired mark is refused
// (deny "retired") and leaves no live lease: the window where a lease
// minted during the command outlives it is closed.
func TestOwnerRevokeScopeRefusesConcurrentMint(t *testing.T) {
	e := newEnvWith(t, withSecondMinter(t))
	mintFor(t, e, "laptop-2", "laptop-dev")
	var arm, fired atomic.Bool
	type minted struct {
		res MintResult
		err error
	}
	done := make(chan minted, 1)
	// The state's clock is read once in an apply, after the change is
	// decided and saved and before it is published (see
	// TestMintRacesSnapshotRemoval). The mint starts there and gets a
	// moment to finish.
	dir := filepath.Dir(e.auditPath)
	e.svc.State = state.New(filepath.Join(dir, "store.enc"), []byte(testPass), e.svc.State.View(),
		filepath.Join(dir, "backup"), 30, hookedNow(e.clock.Now, &arm, func() {
			fired.Store(true)
			go func() {
				res, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "laptop-dev", Presenters: []string{"laptop"}})
				done <- minted{res, err}
			}()
			select {
			case m := <-done:
				done <- m
			case <-time.After(200 * time.Millisecond):
			}
		}))
	arm.Store(true)
	res, err := e.svc.OwnerRevokeScope(OwnerPrincipal, "laptop-dev")
	if err != nil {
		t.Fatal(err)
	}
	if !fired.Load() {
		t.Fatal("lease revoke -scope saved no change: the scope was not marked retired")
	}
	var m minted
	select {
	case m = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the concurrent mint did not finish")
	}
	if m.err == nil {
		t.Fatalf("the mint during the scope revoke got lease %s (revoked %v)", m.res.Lease, leaseIDs(res.Revoked))
	}
	if !errors.Is(m.err, ErrForbidden) || !strings.Contains(m.err.Error(), "retired") {
		t.Fatalf("concurrent mint: %v, want the retired refusal", m.err)
	}
	for _, c := range []string{"laptop", "laptop-2"} {
		for _, l := range e.svc.Leases(as(c)) {
			if l.Scope == "laptop-dev" {
				t.Fatalf("live lease %s of %s on laptop-dev after the scope revoke", l.Lease, c)
			}
		}
	}
}

// TestOwnerRetireClearedByScopeSet: the owner clears the mark of a scope
// lease revoke -scope retired with scope set, with the same content; it
// is minted again.
func TestOwnerRetireClearedByScopeSet(t *testing.T) {
	e := newEnv(t)
	mintFor(t, e, "laptop", "laptop-dev")
	if _, err := e.svc.OwnerRevokeScope(OwnerPrincipal, "laptop-dev"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ScopePut(OwnerPrincipal, "laptop-dev", e.svc.State.View().Scopes["laptop-dev"]); err != nil {
		t.Fatal(err)
	}
	if e.svc.State.View().Retired["laptop-dev"] {
		t.Fatal("scope set left the retired mark")
	}
	mintFor(t, e, "laptop", "laptop-dev")
}

// TestOwnerRetireClearedByDesiredSet: a scope under a writer's prefix
// that lease revoke -scope retired takes mints again once its writer
// names it in a snapshot apply.
func TestOwnerRetireClearedByDesiredSet(t *testing.T) {
	e, _ := leasedEnv(t)
	res, err := e.svc.OwnerRevokeScope(OwnerPrincipal, "pool/a")
	if err != nil || !res.Retired || len(res.Revoked) != 1 {
		t.Fatalf("revoke pool/a: %+v %v", res, err)
	}
	mint := MintRequest{Scope: "pool/a", Presenters: []string{"pool-1"}}
	if _, err := e.svc.Mint(as("backend"), mint); !errors.Is(err, ErrForbidden) {
		t.Fatalf("mint of the retired pool/a: %v, want ErrForbidden", err)
	}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{
		"pool/a": exampleScope("example-token"), "pool/b": exampleScope("example-token"),
	}); err != nil {
		t.Fatal(err)
	}
	if e.svc.State.View().Retired["pool/a"] {
		t.Fatal("the desired set left the retired mark")
	}
	if _, err := e.svc.Mint(as("backend"), mint); err != nil {
		t.Fatalf("mint after the writer named pool/a again: %v", err)
	}
}

// TestOwnerLeases: the owner lists every live lease of every client with
// its id, client, scope, operation id, creation and expiry, sorted by
// client then creation; an expired lease is left out and no token value
// appears anywhere in the result.
func TestOwnerLeases(t *testing.T) {
	e := newEnvWith(t, withSecondMinter(t))
	start := e.clock.Now()
	first, err := e.svc.Mint(as("laptop-2"), MintRequest{Scope: "laptop-dev", OperationID: strings.Repeat("ab", 16)})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(time.Minute)
	second, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "shared", Presenters: []string{"laptop"}})
	if err != nil {
		t.Fatal(err)
	}

	got, err := e.svc.OwnerLeases(OwnerPrincipal)
	if err != nil {
		t.Fatal(err)
	}
	want := []OwnerLease{
		{Lease: second.Lease, Client: "laptop", Scope: "shared", Created: start.Add(time.Minute), Expires: second.Expires},
		{Lease: first.Lease, Client: "laptop-2", Scope: "laptop-dev", OperationID: strings.Repeat("ab", 16), Created: start, Expires: first.Expires},
	}
	if len(got) != len(want) {
		t.Fatalf("leases %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Lease != want[i].Lease || got[i].Client != want[i].Client || got[i].Scope != want[i].Scope ||
			got[i].OperationID != want[i].OperationID || !got[i].Created.Equal(want[i].Created) || !got[i].Expires.Equal(want[i].Expires) {
			t.Fatalf("lease %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range append(slices.Clone(first.Tokens), second.Tokens...) {
		if strings.Contains(string(raw), tok.Token) {
			t.Fatal("the owner lease list holds a token value")
		}
	}

	e.clock.Add(24 * time.Hour)
	if got, err := e.svc.OwnerLeases(OwnerPrincipal); err != nil || len(got) != 0 {
		t.Fatalf("leases after expiry: %+v %v, want none", got, err)
	}
}

// TestOwnerLeasesOnlyOwner: a client principal cannot list the leases of
// every client.
func TestOwnerLeasesOnlyOwner(t *testing.T) {
	e := newEnv(t)
	mintFor(t, e, "laptop", "laptop-dev")
	if got, err := e.svc.OwnerLeases(as("laptop")); !errors.Is(err, ErrForbidden) || got != nil {
		t.Fatalf("OwnerLeases as laptop: %+v %v, want ErrForbidden", got, err)
	}
}
