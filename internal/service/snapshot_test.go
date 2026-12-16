// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/sign"
	"github.com/dantoac/credenza/internal/state"
	"github.com/dantoac/credenza/internal/store"
)

const examplePlan = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// precondition returns the fencing values p reads now; the zero value
// when p may not read a snapshot.
func precondition(e *env, p Principal) Precondition {
	snap, err := e.svc.Snapshot(p)
	if err != nil {
		return Precondition{}
	}
	return snap.Precondition
}

// setScopes makes desired the scopes under p's prefix with one snapshot
// apply that keeps p's hosts as they are.
func setScopes(e *env, p Principal, desired map[string]policy.Scope) (SnapshotResult, error) {
	hosts := []HostSpec{}
	if snap, err := e.svc.Snapshot(p); err == nil {
		for _, h := range snap.Hosts {
			hosts = append(hosts, HostSpec{Name: h.Name, From: h.From})
		}
	}
	return e.svc.ApplySnapshot(p, SnapshotRequest{
		Precondition: precondition(e, p), Scopes: desired, Hosts: hosts, PlanHash: examplePlan,
	})
}

// setHosts makes desired the hosts p created under its prefix with one
// snapshot apply that keeps p's scopes as they are. It returns the proxy
// secrets of the hosts created, by name.
func setHosts(e *env, p Principal, desired []HostSpec) (map[string]string, error) {
	scopes := map[string]policy.Scope{}
	if snap, err := e.svc.Snapshot(p); err == nil {
		scopes = snap.Scopes
	}
	res, err := e.svc.ApplySnapshot(p, SnapshotRequest{
		Precondition: precondition(e, p), Scopes: scopes, Hosts: desired, PlanHash: examplePlan,
	})
	created := map[string]string{}
	for _, c := range res.Created {
		created[c.Name] = c.ProxySecret
	}
	return created, err
}

func backendFP(e *env) string {
	pub, _ := clientKey(e.svc.State.View().Clients["backend"])
	return sign.Fingerprint(pub)
}

func TestSnapshotScopesHostsSameStoreView(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		d.Scopes["pool/a"] = exampleScope("example-token")
		d.Clients["pool-1"] = client.Client{
			ProxySecret: proxySecret(t), Perms: []client.Perm{client.Proxy},
			From: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Accept: []string{"backend"}, CreatedBy: "backend",
		}
	})
	snap, err := e.svc.Snapshot(as("backend"))
	if err != nil {
		t.Fatal(err)
	}
	v := e.svc.State.View()
	if snap.Generation != v.Generation || snap.WriterEpoch != 1 || snap.WriterID != backendFP(e) {
		t.Fatalf("snapshot precondition %+v, want generation %d, epoch 1, writer %s", snap.Precondition, v.Generation, backendFP(e))
	}
	if names := mapsKeys(snap.Scopes); !slices.Equal(names, []string{"pool/a"}) {
		t.Fatalf("snapshot scopes %v, want only pool/a", names)
	}
	if snap.ScopeHashes["pool/a"] != store.ScopeHash(v.Scopes["pool/a"]) {
		t.Fatal("snapshot hash of pool/a differs from the stored scope's")
	}
	if len(snap.Hosts) != 1 || snap.Hosts[0].Name != "pool-1" || snap.Hosts[0].CreatedBy != "backend" ||
		!slices.Equal(snap.Hosts[0].From, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Fatalf("snapshot hosts %+v", snap.Hosts)
	}
	// The snapshot does not change when the store does after it was read.
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Scopes["pool/a"]; !ok {
		t.Fatal("a later change reached a snapshot already read")
	}
	if _, err := e.svc.Snapshot(as("laptop")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Snapshot without scopes and hosts: %v, want ErrForbidden", err)
	}
}

func mapsKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestPlanRejectsMixedGenerationSnapshots(t *testing.T) {
	e := newEnv(t)
	old := precondition(e, as("backend"))
	// The owner changes a client meanwhile: the generation moves on.
	if err := e.svc.ClientSet(OwnerPrincipal, "worker-1", client.Spec{Perms: []client.Perm{client.Proxy}}); err != nil {
		t.Fatal(err)
	}
	if now := precondition(e, as("backend")); now.Generation == old.Generation {
		t.Fatal("a client change kept the generation")
	}
	before := e.svc.State.View()
	_, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: old, Scopes: map[string]policy.Scope{"pool/a": exampleScope("example-token")}, Hosts: []HostSpec{}, PlanHash: examplePlan,
	})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "generation") {
		t.Fatalf("apply at an old generation: %v, want a generation conflict", err)
	}
	if e.svc.State.View() != before {
		t.Fatal("a refused apply changed the store")
	}
	if ev := e.lastEvent(t, "scope"); ev.Decision != "deny" || ev.Reason != "generation" {
		t.Fatalf("audit %+v, want deny reason generation", ev)
	}
}

func TestApplyScopesThenHostsUsesFreshGeneration(t *testing.T) {
	e := newEnv(t)
	first := precondition(e, as("backend"))
	res, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: first, Scopes: map[string]policy.Scope{"pool/a": exampleScope("example-token")}, Hosts: []HostSpec{}, PlanHash: examplePlan,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Generation != first.Generation+1 || res.Generation != e.svc.State.View().Generation {
		t.Fatalf("result generation %d, want %d", res.Generation, first.Generation+1)
	}
	// The second plan must use the generation the first one returned.
	hosts := []HostSpec{{Name: "pool-1"}}
	keep := map[string]policy.Scope{"pool/a": exampleScope("example-token")}
	if _, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: first, Scopes: keep, Hosts: hosts, PlanHash: examplePlan,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("second apply at the first generation: %v, want ErrConflict", err)
	}
	fresh := first
	fresh.Generation = res.Generation
	res2, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{Precondition: fresh, Scopes: keep, Hosts: hosts, PlanHash: examplePlan})
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Created) != 1 || res2.Created[0].Name != "pool-1" || res2.Generation != res.Generation+1 {
		t.Fatalf("second result %+v", res2)
	}
}

func TestStaleWriterWithCurrentGenerationIsFenced(t *testing.T) {
	e := newEnv(t)
	pre := precondition(e, as("backend"))
	for _, c := range []struct {
		name string
		edit func(p *Precondition)
	}{
		{"old epoch", func(p *Precondition) { p.WriterEpoch = 0 }},
		{"future epoch", func(p *Precondition) { p.WriterEpoch++ }},
		{"other writer", func(p *Precondition) { p.WriterID = "AAAA-AAAA-AAAA-AAAA" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			stale := pre
			c.edit(&stale)
			before := e.svc.State.View()
			_, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
				Precondition: stale, Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{}, PlanHash: examplePlan,
			})
			if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "fenced") {
				t.Fatalf("apply with %s: %v, want fenced", c.name, err)
			}
			if e.svc.State.View() != before {
				t.Fatal("a fenced apply changed the store")
			}
			if ev := e.lastEvent(t, "scope"); ev.Decision != "deny" || ev.Reason != "fenced" {
				t.Fatalf("audit %+v, want deny reason fenced", ev)
			}
		})
	}
}

func TestBreakGlassRekeysWriterAndOldKeyIsRejected(t *testing.T) {
	e := newEnv(t)
	old := precondition(e, as("backend"))
	oldFP := backendFP(e)
	pub := newKey(t)
	fp, err := e.svc.Enroll(pub, netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientRekey(OwnerPrincipal, "backend", fp); err != nil {
		t.Fatal(err)
	}
	if _, name, _ := e.svc.KeyFor(oldFP); name != "" {
		t.Fatalf("the old key still names client %q", name)
	}
	now := precondition(e, as("backend"))
	if now.WriterEpoch != old.WriterEpoch+1 || now.WriterID != fp {
		t.Fatalf("after break-glass %+v, want epoch %d and writer %s", now, old.WriterEpoch+1, fp)
	}
	if ev := e.lastEvent(t, "client"); !strings.Contains(ev.Reason, "break-glass epoch=2") {
		t.Fatalf("audit %+v, want reason break-glass epoch=2", ev)
	}
	empty := SnapshotRequest{Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{}, PlanHash: examplePlan}
	for _, pre := range []Precondition{
		old, // the old writer as it was
		{Generation: now.Generation, WriterID: oldFP, WriterEpoch: now.WriterEpoch}, // old key, new epoch read later
	} {
		r := empty
		r.Precondition = pre
		if _, err := e.svc.ApplySnapshot(as("backend"), r); !errors.Is(err, ErrForbidden) {
			t.Fatalf("apply as %+v after break-glass: %v, want fenced", pre, err)
		}
	}
	r := empty
	r.Precondition = now
	if _, err := e.svc.ApplySnapshot(as("backend"), r); err != nil {
		t.Fatalf("apply with the new key and epoch: %v", err)
	}
}

func TestFreshStoreFirstSnapshotApply(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		// Only the writer: no scope or host under its prefixes.
		d.Scopes = map[string]policy.Scope{}
		for _, n := range []string{"laptop", "worker-1"} {
			delete(d.Clients, n)
			delete(d.Writers, n)
		}
		b := d.Clients["backend"]
		b.Mint = nil
		d.Clients["backend"] = b
	})
	snap, err := e.svc.Snapshot(as("backend"))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Scopes) != 0 || len(snap.Hosts) != 0 || len(snap.ForeignHosts) != 0 {
		t.Fatalf("snapshot of a fresh store %+v, want empty", snap)
	}
	res, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: snap.Precondition,
		Scopes:       map[string]policy.Scope{"pool/a": exampleScope("example-token")},
		Hosts:        []HostSpec{{Name: "pool-1"}},
		PlanHash:     examplePlan,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := e.svc.State.View()
	if res.Generation != snap.Generation+1 || len(res.Created) != 1 || res.Created[0].ProxySecret != v.Clients["pool-1"].ProxySecret {
		t.Fatalf("first apply %+v", res)
	}
	if !slices.Equal(v.Clients["backend"].Mint, []string{"pool/a"}) {
		t.Fatalf("backend Mint %v, want [pool/a]", v.Clients["backend"].Mint)
	}
}

func TestSnapshotRejectsBadPlanHash(t *testing.T) {
	e := newEnv(t)
	for _, h := range []string{"", "abc", strings.ToUpper(examplePlan), examplePlan + "0"} {
		_, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
			Precondition: precondition(e, as("backend")), Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{}, PlanHash: h,
		})
		if !errors.Is(err, ErrUsage) {
			t.Fatalf("plan hash %q: %v, want ErrUsage", h, err)
		}
	}
	if _, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: precondition(e, as("backend")), Hosts: []HostSpec{}, PlanHash: examplePlan,
	}); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil scopes: %v, want ErrUsage", err)
	}
	if _, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: precondition(e, as("backend")), Scopes: map[string]policy.Scope{}, PlanHash: examplePlan,
	}); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil hosts: %v, want ErrUsage", err)
	}
}

func TestRestoredCredenzaStoreRequiresReauthorization(t *testing.T) {
	e := newEnv(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	// The owner restores the newest backup over the store and restarts.
	path := filepath.Join(filepath.Dir(e.auditPath), "store.enc")
	backupDir := filepath.Join(filepath.Dir(e.auditPath), "backup")
	names, err := os.ReadDir(backupDir)
	if err != nil || len(names) == 0 {
		t.Fatalf("backups %v: %v", names, err)
	}
	blob, err := os.ReadFile(filepath.Join(backupDir, names[len(names)-1].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := store.Load(path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	e.svc.State = state.New(path, []byte(testPass), d, backupDir, 30, e.clock.Now)

	// The restored generation and epoch match, and still give no authority.
	pre := precondition(e, as("backend"))
	if pre.WriterEpoch != 1 {
		t.Fatalf("restored epoch %d, want 1", pre.WriterEpoch)
	}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{}); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "reauthoriz") {
		t.Fatalf("apply on a restored store: %v, want a reauthorization refusal", err)
	}
	if _, err := e.svc.RekeyHost(as("backend"), "pool-1", pre); !errors.Is(err, ErrForbidden) {
		t.Fatalf("rekey on a restored store: %v, want ErrForbidden", err)
	}
	fp, err := e.svc.Enroll(newKey(t), netip.MustParseAddr("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientRekey(OwnerPrincipal, "backend", fp); err != nil {
		t.Fatal(err)
	}
	if w := e.svc.State.View().Writers["backend"]; w.Reauth || w.Epoch != 2 {
		t.Fatalf("writer after reauthorization %+v, want epoch 2 unmarked", w)
	}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{}); err != nil {
		t.Fatalf("apply after reauthorization: %v", err)
	}
}

// leasedEnv stores pool/a and pool/b under backend's prefix and the host
// pool-1, and mints a lease of pool/a that pool-1 presents.
func leasedEnv(t *testing.T) (*env, string) {
	t.Helper()
	e := newEnv(t)
	if _, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: precondition(e, as("backend")),
		Scopes:       map[string]policy.Scope{"pool/a": exampleScope("example-token"), "pool/b": exampleScope("example-token")},
		Hosts:        []HostSpec{{Name: "pool-1"}},
		PlanHash:     examplePlan,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.Mint(as("backend"), MintRequest{Scope: "pool/a", Presenters: []string{"pool-1"}})
	if err != nil {
		t.Fatal(err)
	}
	return e, res.Tokens[0].Token
}

func TestSnapshotRetainsLeasedRevision(t *testing.T) {
	e, tok := leasedEnv(t)
	// The desired set drops both: pool/a has a lease and stays.
	res, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/c": exampleScope("example-token")})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Retained, []string{"pool/a"}) {
		t.Fatalf("retained %v, want [pool/a]", res.Retained)
	}
	v := e.svc.State.View()
	if _, ok := v.Scopes["pool/a"]; !ok {
		t.Fatal("the leased revision was removed")
	}
	if _, ok := v.Scopes["pool/b"]; ok {
		t.Fatal("the revision without leases was kept")
	}
	if !slices.Equal(v.Clients["backend"].Mint, []string{"laptop-dev", "pool/a", "pool/c"}) {
		t.Fatalf("backend Mint %v, want the retained revision kept", v.Clients["backend"].Mint)
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("the lease of the retained revision was revoked")
	}
	if ev := e.lastEvent(t, "scope"); ev.Decision != "allow" || ev.Reason != "retained=1 revoked=0" {
		t.Fatalf("audit %+v, want reason retained=1 revoked=0", ev)
	}
	// A leased revision cannot change content under the same name.
	changed := exampleScope("example-token")
	changed.Grants[0].Allow[0].Paths = []string{"/v1/"}
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": changed}); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "lease") {
		t.Fatalf("changing a leased revision: %v, want a lease conflict", err)
	}
	// Once the lease ends, the next apply removes it.
	if err := e.svc.Revoke(as("backend"), e.svc.Leases(as("backend"))[0].Lease); err != nil {
		t.Fatal(err)
	}
	res, err = setScopes(e, as("backend"), map[string]policy.Scope{"pool/c": exampleScope("example-token")})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Retained) != 0 {
		t.Fatalf("retained %v after the lease ended", res.Retained)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; ok {
		t.Fatal("pool/a kept after its last lease ended")
	}
}

func TestSnapshotReportsForeignHostUnderPrefix(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		d.Clients["pool-9"] = client.Client{ProxySecret: proxySecret(t), Perms: []client.Perm{client.Proxy}, CreatedBy: "owner"}
	})
	if _, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}}); err != nil {
		t.Fatal(err)
	}
	snap, err := e.svc.Snapshot(as("backend"))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Hosts) != 1 || snap.Hosts[0].Name != "pool-1" {
		t.Fatalf("hosts %+v, want pool-1", snap.Hosts)
	}
	if len(snap.ForeignHosts) != 1 || snap.ForeignHosts[0].Name != "pool-9" || snap.ForeignHosts[0].CreatedBy != "owner" {
		t.Fatalf("foreign hosts %+v, want pool-9 by owner", snap.ForeignHosts)
	}
	// worker-1 is outside the prefix and is not reported.
	for _, h := range append(slices.Clone(snap.Hosts), snap.ForeignHosts...) {
		if h.Name == "worker-1" {
			t.Fatal("snapshot reports a client outside the prefix")
		}
	}
}

func TestSnapshotWarningWithCreatedIsCommitted(t *testing.T) {
	e := newEnv(t)
	// A regular file where the backup directory should be.
	backupDir := filepath.Join(filepath.Dir(e.auditPath), "backup")
	if err := os.WriteFile(backupDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pre := precondition(e, as("backend"))
	res, err := e.svc.ApplySnapshot(as("backend"), SnapshotRequest{
		Precondition: pre, Scopes: map[string]policy.Scope{}, Hosts: []HostSpec{{Name: "pool-1"}}, PlanHash: examplePlan,
	})
	if !errors.Is(err, state.ErrBackup) {
		t.Fatalf("apply with a failing backup: %v, want ErrBackup", err)
	}
	if !res.Committed || len(res.Created) != 1 || res.Generation != pre.Generation+1 {
		t.Fatalf("result %+v, want committed with pool-1 created", res)
	}
	if e.svc.State.View().Clients["pool-1"].ProxySecret != res.Created[0].ProxySecret {
		t.Fatal("the created secret is not the stored one")
	}
}

func TestOwnerMutationInsideManagedPrefixRequiresBreakGlass(t *testing.T) {
	e := newEnv(t)
	if _, err := setScopes(e, as("backend"), map[string]policy.Scope{"pool/a": exampleScope("example-token")}); err != nil {
		t.Fatal(err)
	}
	changed := exampleScope("example-token")
	changed.Grants[0].Allow[0].Paths = []string{"/v1/"}
	if err := e.svc.ScopePut(OwnerPrincipal, "pool/a", changed); !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "break-glass") {
		t.Fatalf("owner put inside a managed prefix: %v, want a break-glass refusal", err)
	}
	if err := e.svc.ScopePut(OwnerPrincipal, "pool/new", changed); !errors.Is(err, ErrForbidden) {
		t.Fatalf("owner add inside a managed prefix: %v, want ErrForbidden", err)
	}
	if err := e.svc.ScopeRemove(OwnerPrincipal, "pool/a"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("owner remove inside a managed prefix: %v, want ErrForbidden", err)
	}
	// Outside every managed prefix the owner verbs are unchanged.
	if err := e.svc.ScopePut(OwnerPrincipal, "laptop-dev", changed); err != nil {
		t.Fatal(err)
	}
	gen := e.svc.State.View().Generation
	if err := e.svc.ScopePutBreakGlass(OwnerPrincipal, "pool/a", changed); err != nil {
		t.Fatalf("break-glass put without leases: %v", err)
	}
	if got := e.svc.State.View().Generation; got != gen+1 {
		t.Fatalf("generation %d after a break-glass put, want %d", got, gen+1)
	}
	if ev := e.lastEvent(t, "scope"); ev.Reason != "break-glass revoked=0" {
		t.Fatalf("audit %+v, want reason break-glass revoked=0", ev)
	}
	if err := e.svc.ScopeRemoveBreakGlass(OwnerPrincipal, "pool/a"); err != nil {
		t.Fatalf("break-glass remove without leases: %v", err)
	}
}

func TestOwnerScopePutCannotMutateLeasedRevision(t *testing.T) {
	e, tok := leasedEnv(t)
	changed := exampleScope("example-token")
	changed.Grants[0].Allow[0].Paths = []string{"/v1/"}
	for _, put := range []func(Principal, string, policy.Scope) error{e.svc.ScopePut, e.svc.ScopePutBreakGlass} {
		if err := put(OwnerPrincipal, "pool/a", changed); err == nil {
			t.Fatal("owner changed a leased revision")
		}
	}
	if err := e.svc.ScopePutBreakGlass(OwnerPrincipal, "pool/a", changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("break-glass put on a leased revision: %v, want ErrConflict", err)
	}
	if store.ScopeHash(e.svc.State.View().Scopes["pool/a"]) == store.ScopeHash(changed) {
		t.Fatal("the leased revision changed")
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("the lease was revoked")
	}
}

func TestBreakGlassCannotDeleteLeasedRevision(t *testing.T) {
	e, tok := leasedEnv(t)
	if err := e.svc.ScopeRemoveBreakGlass(OwnerPrincipal, "pool/a"); !errors.Is(err, ErrConflict) {
		t.Fatalf("break-glass remove of a leased revision: %v, want ErrConflict", err)
	}
	if _, ok := e.svc.State.View().Scopes["pool/a"]; !ok {
		t.Fatal("the leased revision was removed")
	}
	if _, ok := e.svc.Tokens.Lookup(tok); !ok {
		t.Fatal("the lease was revoked")
	}
	// pool/b has no lease: break-glass may remove it.
	if err := e.svc.ScopeRemoveBreakGlass(OwnerPrincipal, "pool/b"); err != nil {
		t.Fatal(err)
	}
}

func TestRekeyHostChecksPrecondition(t *testing.T) {
	e := newEnv(t)
	created, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}})
	if err != nil {
		t.Fatal(err)
	}
	pre := precondition(e, as("backend"))
	stale := pre
	stale.Generation--
	if _, err := e.svc.RekeyHost(as("backend"), "pool-1", stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("rekey at an old generation: %v, want ErrConflict", err)
	}
	fenced := pre
	fenced.WriterEpoch++
	if _, err := e.svc.RekeyHost(as("backend"), "pool-1", fenced); !errors.Is(err, ErrForbidden) {
		t.Fatalf("rekey with another epoch: %v, want ErrForbidden", err)
	}
	if e.svc.State.View().Clients["pool-1"].ProxySecret != created["pool-1"] {
		t.Fatal("a refused rekey changed the secret")
	}
	secret, err := e.svc.RekeyHost(as("backend"), "pool-1", pre)
	if err != nil {
		t.Fatal(err)
	}
	if secret == created["pool-1"] {
		t.Fatal("rekey kept the secret")
	}
	// A new proxy secret is not part of the snapshot: the generation stays.
	if got := precondition(e, as("backend")).Generation; got != pre.Generation {
		t.Fatalf("generation %d after rekey, want %d", got, pre.Generation)
	}
}
