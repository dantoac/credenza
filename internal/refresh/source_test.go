// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package refresh

import (
	"context"
	"errors"
	"testing"

	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/store"
)

func TestSourceStaticAndRenewable(t *testing.T) {
	bind := policy.Binding{Hosts: []string{"api.example.com"}, Header: "Authorization"}
	d := &store.Data{
		Secrets: map[string]store.Secret{
			"example-static": {Value: "EXAMPLE-NOT-A-SECRET-1", Binding: bind},
			"example-empty":  {Binding: bind},
			secretName:       {Type: store.TypeRefresh, RefreshToken: "EXAMPLE-REFRESH-1", Profile: "example-profile", Binding: bind},
		},
		Profiles: map[string]policy.Profile{"example-profile": testProfile()},
	}
	entries := Entries(d)
	if len(entries) != 1 || entries[secretName].RefreshToken != "EXAMPLE-REFRESH-1" || entries[secretName].Profile.Scheme != "Bearer" {
		t.Fatalf("Entries = %+v, want only %s", entries, secretName)
	}

	e := newEnv()
	cfg := e.config()
	cfg.Secrets = func() map[string]Entry { return Entries(d) }
	src := &Source{View: func() *store.Data { return d }, Manager: New(cfg)}
	ctx := context.Background()

	v, scheme, renewable, err := src.Value(ctx, "example-static")
	if err != nil || v != "EXAMPLE-NOT-A-SECRET-1" || scheme != "" || renewable {
		t.Fatalf("static Value = %q, %q, %v, %v", v, scheme, renewable, err)
	}
	v, scheme, renewable, err = src.Value(ctx, secretName)
	if err != nil || v != "EXAMPLE-ACCESS-1" || scheme != "Bearer" || !renewable {
		t.Fatalf("renewable Value = %q, %q, %v, %v", v, scheme, renewable, err)
	}
	for _, name := range []string{"missing", "example-empty"} {
		if _, _, _, err := src.Value(ctx, name); !errors.Is(err, ErrNoSecret) {
			t.Fatalf("Value(%s) = %v, want ErrNoSecret", name, err)
		}
	}

	src.Stale(secretName, "EXAMPLE-ACCESS-1")
	if v, _, _, _ := src.Value(ctx, secretName); v != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Value after Stale = %q, want EXAMPLE-ACCESS-2", v)
	}
}
