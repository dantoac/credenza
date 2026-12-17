// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/refresh"
	"github.com/dantoac/credenza/v4/internal/store"
)

func TestSecretStatusOwnerOnly(t *testing.T) {
	e := newEnvWith(t, func(d *store.Data) {
		withCodex(d)
		withExampleProfile(d)
	})
	if got := e.svc.SecretStatus(as("laptop")); got != nil {
		t.Fatalf("SecretStatus for laptop = %+v, want nil", got)
	}
	exp := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
	last := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	e.refresher.set("codex", refresh.Status{State: "retrying", Expires: exp, LastRefresh: last, LastError: "transient"})
	got := e.svc.SecretStatus(OwnerPrincipal)
	want := []SecretState{
		{Name: "codex", Profile: "chatgpt-codex", State: "retrying", Expires: exp, LastRefresh: last, LastError: "transient"},
		// The Refresher does not know example-secret yet: idle.
		{Name: "example-secret", Profile: "example-profile", State: "idle"},
	}
	if len(got) != len(want) {
		t.Fatalf("SecretStatus = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("SecretStatus[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}
