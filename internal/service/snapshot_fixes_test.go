// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
)

// lendScope lets laptop mint the scope name besides laptop-dev.
func lendScope(t *testing.T, e *env, name string) {
	t.Helper()
	if err := e.svc.ClientSet(OwnerPrincipal, "laptop", client.Spec{
		Perms: []client.Perm{client.Mint, client.Proxy}, Mint: []string{"laptop-dev", name}, DefaultScope: "laptop-dev",
	}); err != nil {
		t.Fatal(err)
	}
}

// TestRetainedScopeIsNotAddedToWriterMint: the owner keeps pool/x, which
// uses a secret backend was never assigned, under backend's prefix and
// lends it to laptop. Retaining it for laptop's lease must not let backend
// mint it.
func TestRetainedScopeIsNotAddedToWriterMint(t *testing.T) {
	e := newEnv(t)
	if _, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ScopePutBreakGlass(OwnerPrincipal, "pool/x", exampleScope("other-token")); err != nil {
		t.Fatal(err)
	}
	lendScope(t, e, "pool/x")
	if _, err := e.svc.Mint(as("laptop"), MintRequest{Scope: "pool/x", Presenters: []string{"worker-1"}}); err != nil {
		t.Fatal(err)
	}
	res, err := setScopes(e, as("backend"), map[string]policy.Scope{})
	if err != nil || !slices.Equal(res.Retained, []string{"pool/x"}) {
		t.Fatalf("apply: %+v, %v; want pool/x retained", res, err)
	}
	if got := e.svc.State.View().Clients["backend"].Mint; !slices.Equal(got, []string{"laptop-dev"}) {
		t.Fatalf("backend Mint %v after retaining pool/x, want [laptop-dev]", got)
	}
	if _, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/x", Presenters: []string{"pool-1"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("backend mints the retained pool/x: %v, want ErrForbidden", err)
	}
}

// TestRetiredScopeRefusesNewLeases: a leased scope left out of the desired
// set drains: nobody opens a new lease on it, the live one renews, and
// once it ends the next apply removes the scope.
func TestRetiredScopeRefusesNewLeases(t *testing.T) {
	e, tok := leasedEnv(t)
	lendScope(t, e, "pool/a")
	lease := e.svc.Leases(as("backend"))[0].Lease
	if res, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil || !slices.Equal(res.Retained, []string{"pool/a"}) {
		t.Fatalf("apply: %+v, %v; want pool/a retained", res, err)
	}
	if ev := e.lastEvent(t, "scope"); !strings.Contains(ev.Diff, "~ scope pool/a retired=true") {
		t.Fatalf("audit diff %q, want pool/a retired", ev.Diff)
	}
	for who, presenter := range map[string]string{"backend": "pool-1", "laptop": "worker-1"} {
		_, err := e.svc.Mint(as(who), MintRequest{Scope: "pool/a", Presenters: []string{presenter}})
		if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "retired") {
			t.Fatalf("%s mints the retired scope: %v, want a retired refusal", who, err)
		}
		if ev := e.lastEvent(t, "mint"); ev.Decision != "deny" || ev.Reason != "retired" || ev.Actor != who {
			t.Fatalf("audit %+v, want deny reason retired by %s", ev, who)
		}
	}
	if got := e.svc.Tokens.Leases("laptop"); len(got) != 0 {
		t.Fatalf("laptop holds %d leases on the retired scope", len(got))
	}
	e.clock.Add(30 * time.Minute)
	if _, err := e.svc.Renew(as("backend"), lease); err != nil {
		t.Fatalf("renew on the retired scope: %v", err)
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("the live lease of the retired scope ended")
	}
	if err := e.svc.Revoke(as("backend"), lease); err != nil {
		t.Fatal(err)
	}
	// Retired holds after the last lease ends, until the scope is removed.
	if _, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a", Presenters: []string{"pool-1"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("mint on the drained retired scope: %v, want ErrForbidden", err)
	}
	if res, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil || len(res.Retained) != 0 {
		t.Fatalf("apply after the lease ended: %+v, %v", res, err)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; ok {
		t.Fatal("the retired scope was not removed")
	}
	// The name is new again once the scope is gone.
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a", Presenters: []string{"pool-1"}}); err != nil {
		t.Fatalf("mint on the scope published again: %v", err)
	}
}

// TestRetiredMarkClears: a retired scope is mintable again when the writer
// puts it back in its desired set, or the owner sets it.
func TestRetiredMarkClears(t *testing.T) {
	same := exampleScope("example-token")
	for name, restore := range map[string]func(e *env) error{
		"desired set": func(e *env) error {
			_, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": same})
			return err
		},
		"owner": func(e *env) error { return e.svc.ScopePutBreakGlass(OwnerPrincipal, "pool/a", same) },
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := leasedEnv(t)
			if _, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil {
				t.Fatal(err)
			}
			req := MintRequest{Scope: "pool/a", Presenters: []string{"pool-1"}}
			if _, err := e.svc.Mint(as("backend"), req); !errors.Is(err, ErrForbidden) {
				t.Fatalf("mint on the retired scope: %v, want ErrForbidden", err)
			}
			if err := restore(e); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.Mint(as("backend"), req); err != nil {
				t.Fatalf("mint after the scope came back: %v", err)
			}
		})
	}
}

// TestRetiringMovesGeneration: retiring a scope is a change a stale plan
// must not undo.
func TestRetiringMovesGeneration(t *testing.T) {
	e, _ := leasedEnv(t)
	// pool/a alone and leased: leaving it out changes nothing but the mark.
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	old := precondition(e, as("backend"))
	if res, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil || res.Generation != old.Generation+1 {
		t.Fatalf("apply that retires pool/a: %+v, %v; want generation %d", res, err, old.Generation+1)
	}
	// The same desired set again changes nothing.
	if res, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil || res.Generation != old.Generation+1 {
		t.Fatalf("the same apply again: %+v, %v; want generation %d", res, err, old.Generation+1)
	}
}

// TestMintReplayOnRetiredScope: a replay opens no lease, so the operation
// id of a live lease still answers it after its scope was retired.
func TestMintReplayOnRetiredScope(t *testing.T) {
	e, _ := leasedEnv(t)
	req := MintRequest{Scope: "pool/a", Presenters: []string{"pool-1"}, OperationID: opA}
	first, err := e.svc.Mint(as("backend"), req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil {
		t.Fatal(err)
	}
	if again, err := e.svc.Mint(as("backend"), req); err != nil || again.Lease != first.Lease {
		t.Fatalf("replay on the retired scope: %+v, %v; want lease %s", again, err, first.Lease)
	}
	req.OperationID = opB
	if _, err := e.svc.Mint(as("backend"), req); !errors.Is(err, ErrForbidden) {
		t.Fatalf("new operation on the retired scope: %v, want ErrForbidden", err)
	}
	// The refused id was not spent.
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Mint(as("backend"), req); err != nil {
		t.Fatalf("the refused operation after the scope came back: %v", err)
	}
}

// clientEvents returns the "client" audit events after the first skip
// events of the log.
func clientEvents(t *testing.T, e *env, skip int) []audit.Event {
	t.Helper()
	var out []audit.Event
	for _, ev := range e.events(t)[skip:] {
		if ev.Event == "client" {
			out = append(out, ev)
		}
	}
	return out
}

// TestApplyAuditsEachHost: the scope event's diff is cut, so every host
// created, moved or removed has a client event of its own.
func TestApplyAuditsEachHost(t *testing.T) {
	e := newEnv(t)
	scopes := map[string]policy.Scope{}
	for i := range 30 {
		scopes[fmt.Sprintf("pool/r%06d", i)] = exampleScope("example-token")
	}
	apply := func(hosts ...HostSpec) (SnapshotResult, []audit.Event) {
		t.Helper()
		skip := len(e.events(t))
		snap, err := e.svc.Snapshot(as("backend"))
		if err != nil {
			t.Fatal(err)
		}
		res, err := e.svc.ApplySnapshot(signed(e, "backend"), SnapshotRequest{
			Precondition: snap.Precondition, Scopes: scopes, Hosts: hosts, PlanHash: examplePlan,
		})
		if err != nil {
			t.Fatal(err)
		}
		return res, clientEvents(t, e, skip)
	}
	check := func(what string, evs []audit.Event, want ...audit.Event) {
		t.Helper()
		if len(evs) != len(want) {
			t.Fatalf("%s: %d client events %+v, want %d", what, len(evs), evs, len(want))
		}
		for i, w := range want {
			if ev := evs[i]; ev.Actor != "backend" || ev.Decision != "allow" || ev.Client != w.Client || ev.Reason != w.Reason || !strings.Contains(ev.Diff, w.Diff) {
				t.Fatalf("%s: client event %+v, want %+v by backend", what, ev, w)
			}
		}
	}
	near := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	far := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}

	res, evs := apply(HostSpec{Name: "pool-hidden", From: near}, HostSpec{Name: "pool-keep", From: near})
	if ev := e.lastEvent(t, "scope"); !strings.Contains(ev.Diff, "(truncated)") || strings.Contains(ev.Diff, "pool-hidden") {
		t.Fatalf("the scope diff is not cut before the hosts; the test proves nothing: %q", ev.Diff)
	}
	check("create", evs,
		audit.Event{Client: "pool-hidden", Reason: "add", Diff: "+ client pool-hidden "},
		audit.Event{Client: "pool-keep", Reason: "add", Diff: "+ client pool-keep "})
	_, evs = apply(HostSpec{Name: "pool-hidden", From: far}, HostSpec{Name: "pool-keep", From: near})
	check("move", evs, audit.Event{Client: "pool-hidden", Reason: "from", Diff: `~ client pool-hidden from=["198.51.100.0/24"]`})
	_, evs = apply(HostSpec{Name: "pool-keep", From: near})
	check("remove", evs, audit.Event{Client: "pool-hidden", Reason: "rm", Diff: "- client pool-hidden"})
	_, evs = apply(HostSpec{Name: "pool-keep", From: near})
	check("no change", evs)

	raw, err := os.ReadFile(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range res.Created {
		if strings.Contains(string(raw), h.ProxySecret) {
			t.Fatalf("the audit log holds the proxy secret of %s", h.Name)
		}
	}
}

// unsyncable makes the directory of e's store impossible to open for
// reading, so the sync after the rename fails, until the returned restore.
func unsyncable(t *testing.T, e *env) (restore func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := filepath.Dir(e.auditPath)
	restore = func() { os.Chmod(dir, 0o700) }
	t.Cleanup(restore)
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	return restore
}

// TestSnapshotDirSyncFailureIsCommitted: the store file is replaced and
// only the directory sync fails. The change is in force: its secrets are
// answered with the error and the writer is not stuck at the old
// generation.
func TestSnapshotDirSyncFailureIsCommitted(t *testing.T) {
	e := newEnv(t)
	pre := precondition(e, as("backend"))
	restore := unsyncable(t, e)
	res, err := e.svc.ApplySnapshot(signed(e, "backend"), SnapshotRequest{
		Precondition: pre, Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{{Name: "pool-1"}}, PlanHash: examplePlan,
	})
	restore()
	if err == nil {
		t.Fatal("the directory sync failure was not reported")
	}
	if !res.Committed || len(res.Created) != 1 || res.Generation != pre.Generation+1 {
		t.Fatalf("result %+v (%v), want committed with pool-1 created", res, err)
	}
	if e.svc.State.View().Clients["pool-1"].ProxySecret != res.Created[0].ProxySecret {
		t.Fatal("the created secret is not the published one")
	}
	if ev := e.lastEvent(t, "scope"); ev.Decision != "allow" {
		t.Fatalf("audit %+v, want an allow", ev)
	}
	if now := precondition(e, as("backend")); now.Generation != res.Generation {
		t.Fatalf("the writer reads generation %d, the store is at %d", now.Generation, res.Generation)
	}
	if _, err := setHosts(e, as("backend"), []HostSpec{}); err != nil {
		t.Fatalf("the next apply: %v", err)
	}
}

// restoreStore puts blob in place of e's store file and reopens the state
// from it, as an owner who restores a copy and restarts serve.
func restoreStore(t *testing.T, e *env, blob []byte) {
	t.Helper()
	dir := filepath.Dir(e.auditPath)
	path := filepath.Join(dir, "store.enc")
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	e.svc.State = state.New(path, []byte(testPass), d, filepath.Join(dir, "backup"), 30, e.clock.Now)
}

// newestBackup returns the last backup copy of e's store.
func newestBackup(t *testing.T, e *env) []byte {
	t.Helper()
	dir := filepath.Join(filepath.Dir(e.auditPath), "backup")
	names, err := os.ReadDir(dir)
	if err != nil || len(names) == 0 {
		t.Fatalf("backups %v: %v", names, err)
	}
	blob, err := os.ReadFile(filepath.Join(dir, names[len(names)-1].Name()))
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

// TestReauthorizationNeverRepeatsAnEpoch: a plan made before a restore
// names the key, epoch and generation the store had then. The owner
// reauthorizes the same key after the restore and the generation climbs
// back to the plan's: the plan is still fenced.
func TestReauthorizationNeverRepeatsAnEpoch(t *testing.T) {
	e := newEnv(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	backup := newestBackup(t, e)
	same, other := newKey(t), newKey(t)
	rekey := func(pub ed25519.PublicKey) Precondition {
		t.Helper()
		fp, err := e.svc.Enroll(pub, netip.MustParseAddr("192.0.2.10"))
		if err != nil {
			t.Fatal(err)
		}
		if err := e.svc.ClientRekey(OwnerPrincipal, "backend", fp); err != nil {
			t.Fatal(err)
		}
		return precondition(e, as("backend"))
	}
	plan := rekey(same)
	if plan.WriterEpoch != 2 {
		t.Fatalf("epoch %d after a rekey without a mark, want 2", plan.WriterEpoch)
	}

	e.clock.Add(time.Hour)
	restoreStore(t, e, backup)
	now := rekey(same)
	if now.WriterID != plan.WriterID || now.Generation != plan.Generation {
		t.Fatalf("after the restore %+v, want the key and generation of the old plan %+v; the test proves nothing", now, plan)
	}
	if _, err := e.svc.ApplySnapshot(signed(e, "backend"), SnapshotRequest{
		Precondition: plan, Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{}, PlanHash: examplePlan,
	}); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("a plan from before the restore: %v, want fenced", err)
	}

	// The epochs after the first restore do not come back after a second.
	last := rekey(other)
	if last.WriterEpoch != now.WriterEpoch+1 {
		t.Fatalf("epoch %d after a rekey without a mark, want %d", last.WriterEpoch, now.WriterEpoch+1)
	}
	e.clock.Add(time.Second)
	restoreStore(t, e, backup)
	if again := rekey(same); again.WriterEpoch <= last.WriterEpoch {
		t.Fatalf("epoch %d after a second restore, want more than %d", again.WriterEpoch, last.WriterEpoch)
	}
}

// TestMintRacesBreakGlassRemoval is TestMintRacesSnapshotRemoval for the
// owner's break-glass remove: either the mint comes first and the remove
// is refused for its lease, or the remove comes first and the mint is
// refused.
func TestMintRacesBreakGlassRemoval(t *testing.T) {
	e := proxyBackend(t)
	var arm atomic.Bool
	done := make(chan error, 1)
	dir := filepath.Dir(e.auditPath)
	e.svc.State = state.New(filepath.Join(dir, "store.enc"), []byte(testPass), e.svc.State.View(),
		filepath.Join(dir, "backup"), 30, hookedNow(e.clock.Now, &arm, func() {
			go func() {
				_, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a"})
				done <- err
			}()
			select {
			case err := <-done:
				done <- err
			case <-time.After(200 * time.Millisecond):
			}
		}))
	arm.Store(true)
	rmErr := e.svc.ScopeRemoveBreakGlass(OwnerPrincipal, "pool/a")
	mintErr := <-done
	_, kept := e.svc.State.View().Scopes["pool/a"]
	leases := len(e.svc.Tokens.Leases("backend"))
	switch {
	case mintErr == nil && (rmErr == nil || !kept || leases != 1):
		t.Fatalf("a lease was handed out on the removed scope (remove %v, kept %v, leases %d)", rmErr, kept, leases)
	case mintErr != nil && (rmErr != nil || kept || leases != 0):
		t.Fatalf("mint refused (%v), but remove %v, kept %v, leases %d", mintErr, rmErr, kept, leases)
	}
}

// TestPrefixMoveKeepsLeasedRevision: taking a leased scope out of its
// writer's prefix does not let the owner's plain verbs remove or change it.
func TestPrefixMoveKeepsLeasedRevision(t *testing.T) {
	e, tok := leasedEnv(t)
	b := e.svc.State.View().Clients["backend"]
	if err := e.svc.ClientSet(OwnerPrincipal, "backend", client.Spec{
		Perms: b.Perms, Mint: b.Mint, ScopePrefix: "moved/", ScopeSecrets: b.ScopeSecrets, HostPrefix: b.HostPrefix,
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ScopeRemove(OwnerPrincipal, "pool/a"); !errors.Is(err, ErrConflict) {
		t.Fatalf("remove of the leased pool/a outside every prefix: %v, want ErrConflict", err)
	}
	changed := exampleScope("example-token")
	changed.Grants[0].Allow[0].Paths = []string{"/v1/"}
	if err := e.svc.ScopePut(OwnerPrincipal, "pool/a", changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("change of the leased pool/a outside every prefix: %v, want ErrConflict", err)
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("the lease was revoked")
	}
}

// TestFenceChecksTheSigningKey: the writer id of a write must be the key
// that signed the request, not only the stored one. A request signed with
// a key replaced meanwhile, or with no known signer, is fenced even when
// it names the current writer id.
func TestFenceChecksTheSigningKey(t *testing.T) {
	e := newEnv(t)
	if _, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}}); err != nil {
		t.Fatal(err)
	}
	pre := precondition(e, as("backend"))
	before := e.svc.State.View()
	for name, signer := range map[string]string{"no signer": "", "another key": sign.Fingerprint(newKey(t))} {
		p := Principal{Name: "backend", SignedBy: signer}
		if _, err := e.svc.ApplySnapshot(p, SnapshotRequest{
			Precondition: pre, Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{}, PlanHash: examplePlan,
		}); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "fenced") {
			t.Fatalf("apply with %s: %v, want fenced", name, err)
		}
		if ev := e.lastEvent(t, "scope"); ev.Decision != "deny" || ev.Reason != "fenced" {
			t.Fatalf("audit %+v, want deny reason fenced", ev)
		}
		if _, err := e.svc.RekeyHost(p, "pool-1", pre); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "fenced") {
			t.Fatalf("rekey with %s: %v, want fenced", name, err)
		}
		if ev := e.lastEvent(t, "client"); ev.Decision != "deny" || ev.Reason != "fenced" || ev.Client != "pool-1" {
			t.Fatalf("audit %+v, want deny reason fenced for pool-1", ev)
		}
	}
	if e.svc.State.View() != before {
		t.Fatal("a fenced request changed the store")
	}
}

// TestRecheckMintRefusesRetired: a scope retired between the first check
// of a mint and its registry insert is refused by the last check.
func TestRecheckMintRefusesRetired(t *testing.T) {
	e, _ := leasedEnv(t)
	d := e.svc.State.View().Clone()
	sc := d.Scopes["pool/a"]
	check := func() error {
		return recheckMint(d, as("backend"), "pool/a", sc, sc.Grants, bindingsFor(d, sc.Grants), secretMetas(d, sc.Grants), []string{"pool-1"}, false)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	d.Retired = map[string]bool{"pool/a": true}
	if err := check(); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("recheck on a retired scope: %v, want a retired refusal", err)
	}
}

func TestConflictCode(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{denyConflict("generation", "x"), "generation"},
		{denyConflict("leased", "x"), "leased"},
		{denyConflict("foreign", "x"), "foreign"},
		{denyConflict("operation", "x"), ""},
		{conflict("x"), ""},
		{deny("leased", "x"), ""},
		{errors.New("x"), ""},
		{nil, ""},
	} {
		if got := ConflictCode(c.err); got != c.want {
			t.Errorf("ConflictCode(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
