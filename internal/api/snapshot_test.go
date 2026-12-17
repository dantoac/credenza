// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ed25519"
	"encoding/json"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
)

const examplePlan = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var writerSpec = client.Spec{
	Perms:       []client.Perm{client.Scopes, client.Hosts, client.Mint},
	ScopePrefix: "pool/", ScopeSecrets: []string{"example-token"}, HostPrefix: "pool-",
}

var exampleScopeJSON = map[string]any{"grants": []any{map[string]any{
	"env": "EXAMPLE_TOKEN", "secret": "example-token", "ttl": "1h",
	"allow": []any{map[string]any{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/"}}},
}}}

type snapshotJSON struct {
	Generation   uint64                     `json:"generation"`
	WriterID     string                     `json:"writer_id"`
	WriterEpoch  uint64                     `json:"writer_epoch"`
	Scopes       map[string]json.RawMessage `json:"scopes"`
	ScopeHashes  map[string]string          `json:"scope_hashes"`
	Hosts        []map[string]any           `json:"hosts"`
	ForeignHosts []map[string]any           `json:"foreign_hosts"`
}

func (e *testEnv) snapshot(t *testing.T, key ed25519.PrivateKey) (snapshotJSON, []byte) {
	t.Helper()
	code, out := e.do(t, key, "GET", "/v1/snapshot", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/snapshot: %d %s", code, out)
	}
	var s snapshotJSON
	if err := json.Unmarshal(out, &s); err != nil {
		t.Fatalf("snapshot body %s: %v", out, err)
	}
	return s, out
}

// putSnapshot sends scopes and hosts with the precondition of snap.
func (e *testEnv) putSnapshot(t *testing.T, key ed25519.PrivateKey, snap snapshotJSON, scopes map[string]any, hosts []any) (int, []byte) {
	t.Helper()
	return e.do(t, key, "PUT", "/v1/snapshot", map[string]any{
		"generation": snap.Generation, "writer_id": snap.WriterID, "writer_epoch": snap.WriterEpoch,
		"scopes": scopes, "hosts": hosts, "plan_hash": examplePlan,
	})
}

type applyJSON struct {
	Generation uint64   `json:"generation"`
	Retained   []string `json:"retained"`
	Created    []struct {
		Name        string `json:"name"`
		ProxySecret string `json:"proxy_secret"`
	} `json:"created"`
	Warning string `json:"warning"`
}

func TestSnapshotRoundTrip(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	snap, _ := e.snapshot(t, key)
	if snap.WriterID != fpOf(key) || snap.WriterEpoch != 1 || snap.Generation == 0 {
		t.Fatalf("snapshot precondition %+v, want writer %s epoch 1", snap, fpOf(key))
	}
	if snap.Scopes == nil || snap.Hosts == nil || snap.ForeignHosts == nil {
		t.Fatalf("snapshot of an empty prefix has null members: %+v", snap)
	}
	code, out := e.putSnapshot(t, key, snap, map[string]any{"pool/a": exampleScopeJSON}, []any{map[string]any{"name": "pool-1", "from": []string{}}})
	var res applyJSON
	if code != http.StatusOK || json.Unmarshal(out, &res) != nil {
		t.Fatalf("PUT /v1/snapshot: %d %s", code, out)
	}
	if res.Generation != snap.Generation+1 || res.Retained == nil || len(res.Created) != 1 || res.Created[0].Name != "pool-1" || res.Warning != "" {
		t.Fatalf("apply answer %s", out)
	}
	again, _ := e.snapshot(t, key)
	if again.Generation != res.Generation || len(again.Scopes) != 1 || len(again.ScopeHashes["pool/a"]) != 64 {
		t.Fatalf("snapshot after apply %+v", again)
	}
	// The same body again is at an old generation.
	if code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{}); code != http.StatusConflict {
		t.Fatalf("PUT at an old generation: %d %s, want 409", code, out)
	}
}

func TestSnapshotNeverReturnsProxySecret(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	// A client under the prefix that the owner made.
	e.approve(t, "pool-9", client.Spec{Perms: []client.Perm{client.Proxy}})
	snap, _ := e.snapshot(t, key)
	code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": []string{"192.0.2.0/24"}}})
	if code != http.StatusOK {
		t.Fatalf("PUT /v1/snapshot: %d %s", code, out)
	}
	snap, body := e.snapshot(t, key)
	v := e.svc.State.View()
	for _, name := range []string{"pool-1", "pool-9"} {
		if s := v.Clients[name].ProxySecret; s == "" || strings.Contains(string(body), s) {
			t.Fatalf("snapshot carries the proxy secret of %s", name)
		}
	}
	if strings.Contains(string(body), "proxy_secret") || strings.Contains(string(body), "canary-") {
		t.Fatalf("snapshot body %s has a secret member", body)
	}
	if len(snap.Hosts) != 1 || !slices.Equal(slices.Sorted(maps.Keys(snap.Hosts[0])), []string{"created_by", "from", "name"}) {
		t.Fatalf("hosts %v, want exactly name, from and created_by", snap.Hosts)
	}
	if len(snap.ForeignHosts) != 1 || snap.ForeignHosts[0]["name"] != "pool-9" ||
		!slices.Equal(slices.Sorted(maps.Keys(snap.ForeignHosts[0])), []string{"created_by", "name"}) {
		t.Fatalf("foreign hosts %v, want pool-9 with name and created_by", snap.ForeignHosts)
	}
	if strings.Contains(e.logs.String(), v.Clients["pool-1"].ProxySecret) {
		t.Fatal("proxy secret reached the error log")
	}
	// A client without both permissions reads no snapshot.
	laptop := e.approve(t, "laptop", laptopSpec)
	if code, out := e.do(t, laptop, "GET", "/v1/snapshot", nil); code != http.StatusForbidden {
		t.Fatalf("snapshot without scopes and hosts: %d %s, want 403", code, out)
	}
	only := e.approve(t, "scoper", client.Spec{Perms: []client.Perm{client.Scopes}, ScopePrefix: "team/"})
	if code, out := e.do(t, only, "GET", "/v1/snapshot", nil); code != http.StatusForbidden {
		t.Fatalf("snapshot with scopes alone: %d %s, want 403", code, out)
	}
}

func TestSnapshotHostFromRoundTrip(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	snap, _ := e.snapshot(t, key)
	from := []string{"192.0.2.0/24", "2001:db8::/32"}
	if code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": from}, map[string]any{"name": "pool-2", "from": []string{}}}); code != http.StatusOK {
		t.Fatalf("PUT /v1/snapshot: %d %s", code, out)
	}
	snap, _ = e.snapshot(t, key)
	got := map[string][]string{}
	for _, h := range snap.Hosts {
		var f []string
		for _, p := range h["from"].([]any) {
			f = append(f, p.(string))
		}
		got[h["name"].(string)] = f
		if h["created_by"] != "backend" {
			t.Fatalf("host %v, want created_by backend", h)
		}
	}
	if !slices.Equal(got["pool-1"], from) || got["pool-2"] != nil || len(got) != 2 {
		t.Fatalf("hosts from %v, want pool-1 %v and pool-2 []", got, from)
	}
	stored := e.svc.State.View().Clients["pool-1"].From
	if !slices.Equal(stored, []netip.Prefix{netip.MustParsePrefix(from[0]), netip.MustParsePrefix(from[1])}) {
		t.Fatalf("stored from %v", stored)
	}
}

func TestSnapshotWarningWithCreatedIsCommitted(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	snap, _ := e.snapshot(t, key)
	// A regular file where the backup directory should be.
	if err := os.RemoveAll(filepath.Join(e.dir, "backup")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "backup"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": []string{}}})
	var res applyJSON
	if code != http.StatusOK || json.Unmarshal(out, &res) != nil {
		t.Fatalf("PUT with a failing backup: %d %s, want 200", code, out)
	}
	if res.Warning == "" || len(res.Created) != 1 || res.Generation != snap.Generation+1 {
		t.Fatalf("answer %s, want the created host with a warning", out)
	}
	if e.svc.State.View().Clients["pool-1"].ProxySecret != res.Created[0].ProxySecret {
		t.Fatal("the created secret is not in force")
	}
	if strings.Contains(e.logs.String(), res.Created[0].ProxySecret) {
		t.Fatal("proxy secret reached the error log")
	}
}

func TestLegacyScopePutIsFenced(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	before := e.svc.State.View()
	for _, c := range []struct{ target, body string }{
		{"/v1/scopes", `{"scopes":{}}`},
		{"/v1/hosts", `{"hosts":[]}`},
	} {
		code, out := e.do(t, key, "PUT", c.target, c.body)
		if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Fatalf("legacy PUT %s: %d %s, want 404 or 405", c.target, code, out)
		}
	}
	if e.svc.State.View() != before {
		t.Fatal("a legacy PUT changed the store")
	}
}

func TestSnapshotFencing(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	other := e.approve(t, "other", client.Spec{
		Perms: []client.Perm{client.Scopes, client.Hosts}, ScopePrefix: "team/", HostPrefix: "team-",
	})
	snap, _ := e.snapshot(t, key)
	// Another client's writer id with backend's key.
	stolen := snap
	stolen.WriterID = fpOf(other)
	if code, out := e.putSnapshot(t, key, stolen, map[string]any{}, []any{}); code != http.StatusForbidden {
		t.Fatalf("PUT with another writer id: %d %s, want 403", code, out)
	}
	stale := snap
	stale.WriterEpoch = 2
	if code, out := e.putSnapshot(t, key, stale, map[string]any{}, []any{}); code != http.StatusForbidden {
		t.Fatalf("PUT with another epoch: %d %s, want 403", code, out)
	}
	for _, body := range []string{
		`{}`,
		`{"generation":1,"writer_id":"x","writer_epoch":1,"scopes":{},"hosts":[]}`,
		`{"generation":1,"writer_id":"x","writer_epoch":1,"hosts":[],"plan_hash":"` + examplePlan + `"}`,
		`{"generation":1,"writer_id":"x","writer_epoch":1,"scopes":{},"plan_hash":"` + examplePlan + `"}`,
		`{"writer_id":"x","writer_epoch":1,"scopes":{},"hosts":[],"plan_hash":"` + examplePlan + `"}`,
		`{"generation":1,"writer_id":"x","scopes":{},"hosts":[],"plan_hash":"` + examplePlan + `"}`,
	} {
		if code, out := e.do(t, key, "PUT", "/v1/snapshot", body); code != http.StatusBadRequest {
			t.Errorf("PUT %s: %d %s, want 400", body, code, out)
		}
	}
}

func TestBreakGlassRekeysWriterAndOldKeyIsRejected(t *testing.T) {
	e := newTestEnv(t, nil)
	old := e.approve(t, "backend", writerSpec)
	snap, _ := e.snapshot(t, old)
	fresh := newKey(t)
	fp, err := e.svc.Enroll(fresh.Public().(ed25519.PublicKey), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if code, out := e.admin(t, "POST", "/v1/admin/clients/backend/rekey", map[string]string{"fingerprint": fp}); code != http.StatusNoContent {
		t.Fatalf("rekey: %d %s", code, out)
	}
	if code, out := e.do(t, old, "GET", "/v1/snapshot", nil); code != http.StatusUnauthorized {
		t.Fatalf("old key after break-glass: %d %s, want 401", code, out)
	}
	if code, out := e.putSnapshot(t, old, snap, map[string]any{}, []any{}); code != http.StatusUnauthorized {
		t.Fatalf("old key PUT after break-glass: %d %s, want 401", code, out)
	}
	now, _ := e.snapshot(t, fresh)
	if now.WriterEpoch != 2 || now.WriterID != fp {
		t.Fatalf("after break-glass %+v, want epoch 2 and the new key", now)
	}
	if code, out := e.putSnapshot(t, fresh, snap, map[string]any{}, []any{}); code != http.StatusForbidden {
		t.Fatalf("new key with the old precondition: %d %s, want 403", code, out)
	}
	if code, out := e.putSnapshot(t, fresh, now, map[string]any{}, []any{}); code != http.StatusOK {
		t.Fatalf("new key with the new precondition: %d %s", code, out)
	}
}

func TestRekeyHostNeedsPrecondition(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	snap, _ := e.snapshot(t, key)
	code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": []string{}}})
	var res applyJSON
	if code != http.StatusOK || json.Unmarshal(out, &res) != nil {
		t.Fatalf("PUT: %d %s", code, out)
	}
	if code, out := e.do(t, key, "POST", "/v1/hosts/pool-1/rekey", nil); code != http.StatusBadRequest {
		t.Fatalf("rekey without a precondition: %d %s, want 400", code, out)
	}
	pre := map[string]any{"generation": snap.Generation, "writer_id": snap.WriterID, "writer_epoch": snap.WriterEpoch}
	if code, out := e.do(t, key, "POST", "/v1/hosts/pool-1/rekey", pre); code != http.StatusConflict {
		t.Fatalf("rekey at an old generation: %d %s, want 409", code, out)
	}
	pre["generation"] = res.Generation
	code, out = e.do(t, key, "POST", "/v1/hosts/pool-1/rekey", pre)
	var rekey struct {
		ProxySecret string `json:"proxy_secret"`
		Generation  uint64 `json:"generation"`
	}
	if code != http.StatusOK || json.Unmarshal(out, &rekey) != nil || rekey.ProxySecret == "" ||
		rekey.ProxySecret == res.Created[0].ProxySecret || rekey.Generation != res.Generation {
		t.Fatalf("rekey: %d %s", code, out)
	}
	if strings.Contains(e.logs.String(), rekey.ProxySecret) {
		t.Fatal("proxy secret reached the error log")
	}
}

func TestOwnerMutationInsideManagedPrefixRequiresBreakGlass(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	snap, _ := e.snapshot(t, key)
	if code, out := e.putSnapshot(t, key, snap, map[string]any{"pool/a": exampleScopeJSON}, []any{}); code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/scopes/pool/a", exampleScopeJSON); code != http.StatusForbidden || !strings.Contains(string(out), "break-glass") {
		t.Fatalf("owner put inside a managed prefix: %d %s, want 403 naming break-glass", code, out)
	}
	if code, out := e.admin(t, "DELETE", "/v1/admin/scopes/pool/a", nil); code != http.StatusForbidden {
		t.Fatalf("owner remove inside a managed prefix: %d %s, want 403", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/scopes/pool/a?break_glass=1", exampleScopeJSON); code != http.StatusNoContent {
		t.Fatalf("break-glass put: %d %s", code, out)
	}
	if code, out := e.admin(t, "DELETE", "/v1/admin/scopes/pool/a?break_glass=1", nil); code != http.StatusNoContent {
		t.Fatalf("break-glass remove: %d %s", code, out)
	}
	if code, out := e.admin(t, "PUT", "/v1/admin/scopes/laptop-dev?break_glass=yes", exampleScopeJSON); code != http.StatusBadRequest {
		t.Fatalf("break_glass=yes: %d %s, want 400", code, out)
	}
}
