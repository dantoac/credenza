// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/service"
)

// lastAudit returns the last line of the audit log of e.
func (e *testEnv) lastAudit(t *testing.T) audit.Event {
	t.Helper()
	f, err := os.Open(filepath.Join(e.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var last audit.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		last = audit.Event{}
		if err := json.Unmarshal(sc.Bytes(), &last); err != nil {
			t.Fatalf("audit line %q: %v", sc.Text(), err)
		}
	}
	return last
}

// errorCode returns the "code" member of an error answer.
func errorCode(t *testing.T, out []byte) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if err := json.Unmarshal(out, &body); err != nil || !strings.HasPrefix(body.Error, "credenza: ") {
		t.Fatalf("error answer %s: %v", out, err)
	}
	return body.Code
}

// TestForeignWriterIDIsAudited: a write or a rekey that names a writer id
// other than the key that signed it is fenced and leaves a deny.
func TestForeignWriterIDIsAudited(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	other := e.approve(t, "other", client.Spec{
		Perms: []client.Perm{client.Scopes, client.Hosts}, ScopePrefix: "team/", HostPrefix: "team-",
	})
	snap, _ := e.snapshot(t, key)
	if code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": []string{}}}); code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, out)
	}
	snap, _ = e.snapshot(t, key)
	snap.WriterID = fpOf(other)
	before := e.svc.State.View()
	if code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{}); code != http.StatusForbidden {
		t.Fatalf("PUT with another writer id: %d %s, want 403", code, out)
	}
	if ev := e.lastAudit(t); ev.Event != "scope" || ev.Actor != "backend" || ev.Decision != "deny" || ev.Reason != "fenced" {
		t.Fatalf("audit after the PUT %+v, want a fenced scope deny by backend", ev)
	}
	code, out := e.do(t, key, "POST", "/v1/hosts/pool-1/rekey", map[string]any{
		"generation": snap.Generation, "writer_id": snap.WriterID, "writer_epoch": snap.WriterEpoch,
	})
	if code != http.StatusForbidden {
		t.Fatalf("rekey with another writer id: %d %s, want 403", code, out)
	}
	if ev := e.lastAudit(t); ev.Event != "client" || ev.Actor != "backend" || ev.Client != "pool-1" || ev.Decision != "deny" || ev.Reason != "fenced" {
		t.Fatalf("audit after the rekey %+v, want a fenced client deny by backend", ev)
	}
	if e.svc.State.View() != before {
		t.Fatal("a fenced request changed the store")
	}
}

// TestSnapshotHostNeedsFrom: a host without its networks is a bad request,
// never a host open to any network; [] says any network.
func TestSnapshotHostNeedsFrom(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	near := []string{"192.0.2.0/24"}
	snap, _ := e.snapshot(t, key)
	if code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": near}}); code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, out)
	}
	snap, _ = e.snapshot(t, key)
	for what, host := range map[string]map[string]any{
		"absent": {"name": "pool-1"},
		"null":   {"name": "pool-1", "from": nil},
	} {
		code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{host})
		if code != http.StatusBadRequest || !strings.Contains(string(out), "from") {
			t.Fatalf("host with from %s: %d %s, want 400 naming from", what, code, out)
		}
		if got := e.svc.State.View().Clients["pool-1"].From; len(got) != 1 || got[0] != netip.MustParsePrefix(near[0]) {
			t.Fatalf("host with from %s: stored networks %v, want %v", what, got, near)
		}
	}
	if code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": []string{}}}); code != http.StatusOK {
		t.Fatalf("host with from []: %d %s", code, out)
	}
	if got := e.svc.State.View().Clients["pool-1"].From; len(got) != 0 {
		t.Fatalf("stored networks %v after from [], want none", got)
	}
}

// TestConflictCodes: a 409 of a snapshot write says whether to read again
// (generation), to publish under a new name (leased) or to give up the
// host's name (foreign).
func TestConflictCodes(t *testing.T) {
	e := newTestEnv(t, nil)
	key, _ := writerLease(t, e)
	e.approve(t, "pool-9", client.Spec{Perms: []client.Perm{client.Proxy}})
	hosts := []any{map[string]any{"name": "pool-1", "from": []string{}}}
	same := map[string]any{"pool/r000001": exampleScopeJSON}
	snap, _ := e.snapshot(t, key)

	stale := snap
	stale.Generation--
	code, out := e.putSnapshot(t, key, stale, same, hosts)
	if code != http.StatusConflict || errorCode(t, out) != "generation" {
		t.Fatalf("PUT at an old generation: %d %s, want 409 with code generation", code, out)
	}
	code, out = e.do(t, key, "POST", "/v1/hosts/pool-1/rekey", map[string]any{
		"generation": stale.Generation, "writer_id": snap.WriterID, "writer_epoch": snap.WriterEpoch,
	})
	if code != http.StatusConflict || errorCode(t, out) != "generation" {
		t.Fatalf("rekey at an old generation: %d %s, want 409 with code generation", code, out)
	}

	narrower := map[string]any{"grants": []any{map[string]any{
		"env": "EXAMPLE_TOKEN", "secret": "example-token", "ttl": "1h",
		"allow": []any{map[string]any{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/v1/"}}},
	}}}
	code, out = e.putSnapshot(t, key, snap, map[string]any{"pool/r000001": narrower}, hosts)
	if code != http.StatusConflict || errorCode(t, out) != "leased" {
		t.Fatalf("PUT that changes a leased scope: %d %s, want 409 with code leased", code, out)
	}
	code, out = e.admin(t, "DELETE", "/v1/admin/scopes/pool/r000001?break_glass=1", nil)
	if code != http.StatusConflict || errorCode(t, out) != "leased" {
		t.Fatalf("owner remove of a leased scope: %d %s, want 409 with code leased", code, out)
	}

	code, out = e.putSnapshot(t, key, snap, same, append(hosts, map[string]any{"name": "pool-9", "from": []string{}}))
	if code != http.StatusConflict || errorCode(t, out) != "foreign" {
		t.Fatalf("PUT that names a foreign host: %d %s, want 409 with code foreign", code, out)
	}
	if ev := e.lastAudit(t); ev.Event != "scope" || ev.Decision != "deny" || ev.Reason != "foreign" {
		t.Fatalf("audit %+v, want a foreign deny", ev)
	}

	// Any other conflict has no code.
	code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{"scope": "pool/r000001", "operation_id": exampleOp, "presenters": []string{"pool-1"}, "envs": []string{"EXAMPLE_TOKEN"}})
	if code != http.StatusConflict || errorCode(t, out) != "" {
		t.Fatalf("operation conflict: %d %s, want 409 without a code", code, out)
	}
}

// TestSnapshotDirSyncFailureWarns: the store was replaced and only the
// directory sync failed: 200 with the created secret and a warning, and
// the next write is at the new generation.
func TestSnapshotDirSyncFailureWarns(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	e := newTestEnv(t, nil)
	key := e.approve(t, "backend", writerSpec)
	snap, _ := e.snapshot(t, key)
	if err := os.Chmod(e.dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(e.dir, 0o700) })
	code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{map[string]any{"name": "pool-1", "from": []string{}}})
	if err := os.Chmod(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var res applyJSON
	if code != http.StatusOK || json.Unmarshal(out, &res) != nil || res.Warning == "" || len(res.Created) != 1 || res.Generation != snap.Generation+1 {
		t.Fatalf("PUT with a failing directory sync: %d %s, want 200 with the created host and a warning", code, out)
	}
	snap, _ = e.snapshot(t, key)
	if snap.Generation != res.Generation {
		t.Fatalf("snapshot at generation %d, the write answered %d", snap.Generation, res.Generation)
	}
	if code, out := e.putSnapshot(t, key, snap, map[string]any{}, []any{}); code != http.StatusOK {
		t.Fatalf("the next PUT: %d %s", code, out)
	}
}

// TestPolicyDocDescribesTheSnapshotRoute: the backend example of
// docs/policy.md is a body PUT /v1/snapshot accepts, and the document
// names the removed routes only to say they are gone.
func TestPolicyDocDescribesTheSnapshotRoute(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "policy.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(raw)), " ")
	gone := "The former `PUT /v1/scopes` and `PUT /v1/hosts` are gone."
	if rest := strings.Replace(text, gone, "", 1); rest == text || strings.Contains(rest, "/v1/scopes") || strings.Contains(rest, "PUT /v1/hosts") {
		t.Fatal("docs/policy.md describes PUT /v1/scopes or PUT /v1/hosts as live routes")
	}
	var example map[string]any
	for _, m := range regexp.MustCompile("(?s)```json\n(.*?)```").FindAllSubmatch(raw, -1) {
		if strings.Contains(string(m[1]), `"plan_hash"`) {
			if err := json.Unmarshal(m[1], &example); err != nil {
				t.Fatalf("snapshot example of docs/policy.md: %v", err)
			}
		}
	}
	if example == nil {
		t.Fatal("docs/policy.md has no snapshot example")
	}
	e := newTestEnv(t, nil)
	if err := e.svc.SecretSet(service.OwnerPrincipal, "example-api", service.SecretInput{
		Value: "canary-3", Binding: policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization", DenyPaths: []string{"/admin/"}},
	}, false); err != nil {
		t.Fatal(err)
	}
	key := e.approve(t, "backend", client.Spec{
		Perms:       []client.Perm{client.Scopes, client.Hosts, client.Mint},
		ScopePrefix: "pool/", ScopeSecrets: []string{"example-api"}, HostPrefix: "worker-",
	})
	snap, _ := e.snapshot(t, key)
	example["generation"], example["writer_id"], example["writer_epoch"] = snap.Generation, snap.WriterID, snap.WriterEpoch
	if code, out := e.do(t, key, "PUT", "/v1/snapshot", example); code != http.StatusOK {
		t.Fatalf("the example of docs/policy.md: %d %s", code, out)
	}
}
