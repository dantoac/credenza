// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/store"
)

func TestSetHostsCreatesProxyOnly(t *testing.T) {
	e := newEnv(t)
	from := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	created, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1", From: from}})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := e.svc.State.View().Clients["pool-1"]
	if !ok {
		t.Fatal("pool-1 not stored")
	}
	if !slices.Equal(c.Perms, []client.Perm{client.Proxy}) || !slices.Equal(c.Accept, []string{"backend"}) || c.CreatedBy != "backend" {
		t.Fatalf("pool-1 %+v, want proxy only, accepting and created by backend", c)
	}
	if !slices.Equal(c.From, from) {
		t.Fatalf("pool-1 From %v, want %v", c.From, from)
	}
	if len(created) != 1 || created["pool-1"] == "" || created["pool-1"] != c.ProxySecret {
		t.Fatalf("created %v, want the proxy secret of pool-1", created)
	}
	// The same set again creates nothing and returns no secret.
	again, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1", From: from}})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second SetHosts returned %v, want nothing", again)
	}
	if e.svc.State.View().Clients["pool-1"].ProxySecret != c.ProxySecret {
		t.Fatal("second SetHosts changed the proxy secret")
	}
	if ev := e.lastEvent(t, "scope"); ev.Actor != "backend" || ev.Decision != "allow" {
		t.Fatalf("audit %+v", ev)
	}
}

func TestSetHostsDeletesExtras(t *testing.T) {
	e := newEnv(t)
	if _, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}, {Name: "pool-2"}}); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.Mint(as("backend"), MintRequest{Presenters: []string{"pool-2"}, Scope: "laptop-dev"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.State.View().Clients["pool-2"]; ok {
		t.Fatal("pool-2 still stored")
	}
	if !slices.Contains(e.closer.names(), "pool-2") {
		t.Fatalf("closed %v, want pool-2", e.closer.names())
	}
	if _, ok := e.svc.Tokens.Lookup(res.Tokens[0].Token); ok {
		t.Fatal("lease presented only by pool-2 still live")
	}
}

func TestSetHostsOutsidePrefix(t *testing.T) {
	e := newEnv(t)
	_, err := setHosts(e, as("backend"), []HostSpec{{Name: "worker-1"}})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("host outside the prefix: %v, want ErrForbidden", err)
	}
	if _, err := setHosts(e, as("laptop"), []HostSpec{{Name: "pool-1"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("SetHosts without the hosts permission: %v, want ErrForbidden", err)
	}
}

func TestRekeyHost(t *testing.T) {
	e := newEnv(t)
	created, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := e.svc.RekeyHost(signed(e, "backend"), "pool-1", precondition(e, as("backend")))
	if err != nil {
		t.Fatal(err)
	}
	if secret == "" || secret == created["pool-1"] || e.svc.State.View().Clients["pool-1"].ProxySecret != secret {
		t.Fatal("RekeyHost did not store a new proxy secret")
	}
	if !slices.Contains(e.closer.names(), "pool-1") {
		t.Fatal("RekeyHost did not close pool-1")
	}
	if _, err := e.svc.RekeyHost(signed(e, "backend"), "worker-1", precondition(e, as("backend"))); !errors.Is(err, ErrForbidden) {
		t.Fatalf("RekeyHost outside the prefix: %v, want ErrForbidden", err)
	}
}

func TestRemovedCreatorHostsGoToOwner(t *testing.T) {
	e := newEnv(t)
	if _, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-1"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ClientRemove(OwnerPrincipal, "backend"); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.State.View().Clients["pool-1"].CreatedBy; got != "owner" {
		t.Fatalf("pool-1 CreatedBy %q after its creator was removed, want owner", got)
	}
}

func TestHostsLeaveOthersUnderPrefix(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		d.Clients["pool-9"] = client.Client{ProxySecret: proxySecret(t), Perms: []client.Perm{client.Proxy}, CreatedBy: "owner"}
	})
	if _, err := setHosts(e, as("backend"), []HostSpec{{Name: "pool-9"}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("SetHosts on a client the owner created: %v, want ErrConflict", err)
	}
	if _, err := e.svc.RekeyHost(signed(e, "backend"), "pool-9", precondition(e, as("backend"))); !errors.Is(err, ErrForbidden) {
		t.Fatalf("RekeyHost on a client the owner created: %v, want ErrForbidden", err)
	}
	// An empty set removes only what backend created.
	if _, err := setHosts(e, as("backend"), []HostSpec{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.State.View().Clients["pool-9"]; !ok {
		t.Fatal("SetHosts removed a client the owner created")
	}
}
