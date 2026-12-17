// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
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
// answers an empty list. A missing, repeated or invalid scope is 400.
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
	for _, q := range []string{"?scope=laptop-dev", "?scope=no-such-scope"} {
		code, out = e.admin(t, "DELETE", "/v1/admin/leases"+q, nil)
		if code != http.StatusOK || strings.TrimSpace(string(out)) != `{"revoked":[]}` {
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
