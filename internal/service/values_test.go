// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
)

// TestNoValueInAuditOrErrors runs many operations, failing ones included,
// and checks that no secret value and no proxy secret appears in the
// audit file or in any returned error.
func TestNoValueInAuditOrErrors(t *testing.T) {
	e := newEnv(t)
	values := []string{"canary-1", "canary-2", "canary-3", "canary-4", "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	for _, c := range e.svc.State.View().Clients {
		values = append(values, c.ProxySecret)
	}
	var errs []error
	keep := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	keep(e.svc.SecretSet(OwnerPrincipal, "example-token", static("canary-3", bind), true))
	keep(e.svc.SecretSet(OwnerPrincipal, "example-token", static("canary-4", bind), false))
	keep(e.svc.SecretSet(OwnerPrincipal, "new-token", static(" canary-4", bind), false))
	keep(e.svc.SecretSet(OwnerPrincipal, "new-token", static("canary-4\n", bind), false))
	keep(e.svc.SecretSet(OwnerPrincipal, "new-token", static("canary-4", policy.Binding{Header: "Cookie"}), false))
	keep(e.svc.SecretSet(OwnerPrincipal, "codex", codexInput(), false))
	keep(e.svc.SecretSet(OwnerPrincipal, "codex", codexInput(), false))
	bad := codexInput()
	bad.RefreshToken, bad.Meta = "EXAMPLE-REFRESH-2", nil
	keep(e.svc.SecretSet(OwnerPrincipal, "codex", bad, true))
	bad = codexInput()
	bad.RefreshToken, bad.Value = "EXAMPLE-REFRESH-2", "canary-4"
	keep(e.svc.SecretSet(OwnerPrincipal, "codex", bad, true))
	repl := codexInput()
	repl.RefreshToken = "EXAMPLE-REFRESH-2"
	keep(e.svc.SecretSet(OwnerPrincipal, "codex", repl, true))
	keep(e.svc.ProfilePut(OwnerPrincipal, "example-profile", exampleProfile(), false))
	_, err := e.svc.Mint(as("laptop"), MintRequest{Presenters: []string{"worker-1"}})
	keep(err)
	_, err = e.svc.Mint(as("laptop"), MintRequest{Scope: "shared"})
	keep(err)
	created, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}, {Name: "pool-2"}})
	keep(err)
	for _, s := range created {
		values = append(values, s)
	}
	rekeyed, err := e.svc.RekeyHost(signed(e, "backend"), "pool-1", precondition(e, as("backend")))
	keep(err)
	values = append(values, rekeyed)
	_, err = setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}})
	keep(err)
	fp, err := e.svc.Enroll(newKey(t), netip.MustParseAddr("192.0.2.30"))
	keep(err)
	keep(e.svc.ClientApprove(OwnerPrincipal, "laptop-2", fp, client.Spec{Perms: []client.Perm{client.Proxy}, Accept: []string{"laptop"}}))
	fp, err = e.svc.Enroll(newKey(t), netip.MustParseAddr("192.0.2.31"))
	keep(err)
	keep(e.svc.ClientRekey(OwnerPrincipal, "laptop", fp))
	keep(e.svc.ClientRemove(OwnerPrincipal, "laptop-2"))
	keep(e.svc.SecretRemove(OwnerPrincipal, "example-token"))
	for _, c := range e.svc.State.View().Clients {
		values = append(values, c.ProxySecret)
	}
	if len(errs) == 0 {
		t.Fatal("no operation failed; the error scan checks nothing")
	}
	raw, err := os.ReadFile(e.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		if v == "" {
			continue
		}
		if strings.Contains(string(raw), v) {
			t.Errorf("audit log holds a secret value or proxy secret (%d bytes)", len(v))
		}
		for _, err := range errs {
			if strings.Contains(err.Error(), v) {
				t.Errorf("error %q holds a secret value or proxy secret", err)
			}
		}
	}
}
