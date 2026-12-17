// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestAdminLeaseRevoke: DELETE /v1/admin/leases/{id} revokes a live
// lease of any client and answers the lease, its scope and its client;
// an unknown or already revoked id is 404 with the id in the message.
func TestAdminLeaseRevoke(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	var minted struct {
		Lease string `json:"lease"`
	}
	if err := json.Unmarshal(out, &minted); err != nil {
		t.Fatal(err)
	}

	code, out = e.admin(t, "DELETE", "/v1/admin/leases/"+minted.Lease, nil)
	if code != http.StatusOK {
		t.Fatalf("owner revoke: %d %s", code, out)
	}
	var got struct {
		Revoked []struct {
			Lease  string `json:"lease"`
			Scope  string `json:"scope"`
			Client string `json:"client"`
		} `json:"revoked"`
	}
	if err := json.Unmarshal(out, &got); err != nil || len(got.Revoked) != 1 ||
		got.Revoked[0].Lease != minted.Lease || got.Revoked[0].Scope != "laptop-dev" || got.Revoked[0].Client != "laptop" {
		t.Fatalf("owner revoke body %s (%v)", out, err)
	}
	if code, out = e.do(t, key, "GET", "/v1/leases", nil); code != http.StatusOK || strings.Contains(string(out), minted.Lease) {
		t.Fatalf("client leases after the owner revoke: %d %s", code, out)
	}
	for _, id := range []string{minted.Lease, "ls_unknown"} {
		code, out = e.admin(t, "DELETE", "/v1/admin/leases/"+id, nil)
		if code != http.StatusNotFound || !strings.Contains(string(out), id) {
			t.Fatalf("owner revoke of %s: %d %s, want 404 naming it", id, code, out)
		}
	}
}

// TestAdminLeaseRevokeScope: DELETE /v1/admin/leases?scope=<name>
// revokes every live lease of the scope and answers them; a second call
// answers an empty list, with the scope still retired. A missing, repeated or invalid scope is 400.
func TestAdminLeaseRevokeScope(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	var ids []string
	for range 2 {
		code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{})
		if code != http.StatusOK {
			t.Fatalf("mint: %d %s", code, out)
		}
		var minted struct {
			Lease string `json:"lease"`
		}
		if err := json.Unmarshal(out, &minted); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, minted.Lease)
	}
	code, out := e.admin(t, "DELETE", "/v1/admin/leases?scope=laptop-dev", nil)
	if code != http.StatusOK {
		t.Fatalf("owner revoke scope: %d %s", code, out)
	}
	for _, id := range ids {
		if !strings.Contains(string(out), id) {
			t.Fatalf("owner revoke scope body %s does not list %s", out, id)
		}
	}
	if code, out = e.do(t, key, "GET", "/v1/leases", nil); code != http.StatusOK || strings.Contains(string(out), "ls_") {
		t.Fatalf("client leases after the scope revoke: %d %s", code, out)
	}
	for q, want := range map[string]string{
		"?scope=laptop-dev":    `{"retired":true,"revoked":[]}`,
		"?scope=no-such-scope": `{"retired":false,"revoked":[]}`,
	} {
		code, out = e.admin(t, "DELETE", "/v1/admin/leases"+q, nil)
		if code != http.StatusOK || strings.TrimSpace(string(out)) != want {
			t.Fatalf("owner revoke %s again: %d %s, want 200 and an empty list", q, code, out)
		}
	}
	for _, q := range []string{"", "?scope=", "?scope=a&scope=b", "?scope=bad%20name"} {
		if code, out = e.admin(t, "DELETE", "/v1/admin/leases"+q, nil); code != http.StatusBadRequest {
			t.Fatalf("owner revoke %q: %d %s, want 400", q, code, out)
		}
	}
}

// TestAdminLeaseRevokeNotOnNetwork: the owner revocation exists only on
// the admin socket.
func TestAdminLeaseRevokeNotOnNetwork(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	for _, p := range []string{"/v1/admin/leases/ls_x", "/v1/admin/leases?scope=laptop-dev"} {
		if code, out := e.do(t, key, "DELETE", p, nil); code != http.StatusNotFound {
			t.Fatalf("DELETE %s on the network API: %d %s, want 404", p, code, out)
		}
	}
}

// TestAdminLeaseRevokeScopeRetires: DELETE /v1/admin/leases?scope=<name>
// answers "retired": true for a scope it marked (or found marked) and
// false for one that does not exist; a mint of the retired scope is then
// refused.
func TestAdminLeaseRevokeScopeRetires(t *testing.T) {
	e := newTestEnv(t, nil)
	key := e.approve(t, "laptop", laptopSpec)
	if code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{}); code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	for _, tc := range []struct {
		q       string
		retired bool
		n       int
	}{{"laptop-dev", true, 1}, {"laptop-dev", true, 0}, {"no-such-scope", false, 0}} {
		code, out := e.admin(t, "DELETE", "/v1/admin/leases?scope="+tc.q, nil)
		var got struct {
			Retired *bool             `json:"retired"`
			Revoked []json.RawMessage `json:"revoked"`
		}
		if code != http.StatusOK || json.Unmarshal(out, &got) != nil || got.Retired == nil ||
			*got.Retired != tc.retired || got.Revoked == nil || len(got.Revoked) != tc.n {
			t.Fatalf("revoke scope %s: %d %s, want retired=%v and %d lease(s)", tc.q, code, out, tc.retired, tc.n)
		}
	}
	if code, out := e.do(t, key, "POST", "/v1/leases", map[string]any{}); code != http.StatusForbidden || !strings.Contains(string(out), "retired") {
		t.Fatalf("mint of the retired scope: %d %s, want 403 retired", code, out)
	}
}

// TestAdminLeaseList: GET /v1/admin/leases lists every live lease of
// every client with lease, client, scope, operation_id, created_at and
// expires, never a token; none is an empty list. It exists only on the
// admin socket.
func TestAdminLeaseList(t *testing.T) {
	e := newTestEnv(t, nil)
	code, out := e.admin(t, "GET", "/v1/admin/leases", nil)
	if code != http.StatusOK || strings.TrimSpace(string(out)) != "[]" {
		t.Fatalf("empty list: %d %s, want []", code, out)
	}
	key := e.approve(t, "laptop", laptopSpec)
	op := strings.Repeat("0f", 16)
	code, out = e.do(t, key, "POST", "/v1/leases", map[string]any{"operation_id": op})
	if code != http.StatusOK {
		t.Fatalf("mint: %d %s", code, out)
	}
	var minted struct {
		Lease  string `json:"lease"`
		Tokens []struct {
			Token string `json:"token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal(out, &minted); err != nil || len(minted.Tokens) == 0 {
		t.Fatalf("mint body %s (%v)", out, err)
	}

	code, out = e.admin(t, "GET", "/v1/admin/leases", nil)
	if code != http.StatusOK {
		t.Fatalf("list: %d %s", code, out)
	}
	for _, tk := range minted.Tokens {
		if strings.Contains(string(out), tk.Token) {
			t.Fatal("the owner lease list holds a token value")
		}
	}
	var got []map[string]any
	if err := json.Unmarshal(out, &got); err != nil || len(got) != 1 {
		t.Fatalf("list body %s (%v)", out, err)
	}
	l := got[0]
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"client", "created_at", "expires", "lease", "operation_id", "scope"}) {
		t.Fatalf("list fields %v", keys)
	}
	if l["lease"] != minted.Lease || l["client"] != "laptop" || l["scope"] != "laptop-dev" || l["operation_id"] != op {
		t.Fatalf("list entry %v", l)
	}
	for _, f := range []string{"created_at", "expires"} {
		if _, err := time.Parse(time.RFC3339Nano, l[f].(string)); err != nil {
			t.Fatalf("%s %v: %v", f, l[f], err)
		}
	}
	if code, out := e.do(t, key, "GET", "/v1/admin/leases", nil); code != http.StatusNotFound {
		t.Fatalf("GET /v1/admin/leases on the network API: %d %s, want 404", code, out)
	}
}
