// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"
	"testing"
)

func TestBindingHeaderFixedList(t *testing.T) {
	if err := (Binding{Header: "Cookie"}).Validate(); err == nil {
		t.Error("Cookie: Validate succeeded, want error")
	} else if !strings.HasPrefix(err.Error(), "policy: ") {
		t.Errorf("error %q lacks the policy: prefix", err)
	}
	if err := (Binding{Header: "X-Api-Key"}).Validate(); err != nil {
		t.Errorf("X-Api-Key: %v", err)
	}
	if err := (Binding{Header: "Authorization"}).Validate(); err != nil {
		t.Errorf("Authorization: %v", err)
	}
	if err := (Binding{Header: "X-Auth-Key"}).Validate(); err != nil {
		t.Errorf("X-Auth-Key: %v", err)
	}
	if err := (Binding{Header: "X-Auth-Email"}).Validate(); err == nil {
		t.Error("X-Auth-Email: Validate succeeded, want error")
	}
	if err := (Binding{Header: "authorization"}).Validate(); err == nil {
		t.Error("lowercase authorization: Validate succeeded, want error")
	}
}

func TestBindingValidate(t *testing.T) {
	tests := []struct {
		name string
		b    Binding
		want string // "" means success
	}{
		{"no hosts", Binding{Header: "Authorization"}, ""},
		{"hosts and deny", Binding{Hosts: []string{"api.example.com"}, Header: "Authorization", DenyPaths: []string{"/tokens/", "/admin"}}, ""},
		{"bad host", Binding{Hosts: []string{"API.example.com"}, Header: "Authorization"}, "hosts[0]"},
		{"ip host", Binding{Hosts: []string{"192.0.2.1"}, Header: "Authorization"}, "hosts[0]"},
		{"repeated host", Binding{Hosts: []string{"api.example.com", "example.com", "api.example.com"}, Header: "Authorization"}, "hosts[2]"},
		{"bad deny path", Binding{Header: "Authorization", DenyPaths: []string{"tokens"}}, "deny_paths[0]"},
		{"deny path dotdot", Binding{Header: "Authorization", DenyPaths: []string{"/a/../b"}}, "deny_paths[0]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.b.Validate()
			if tt.want == "" {
				if err != nil {
					t.Errorf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Validate error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestBindingDenies(t *testing.T) {
	b := Binding{DenyPaths: []string{"/tokens/", "/admin"}}
	tests := []struct {
		path string
		want bool
	}{
		{"/tokens/", true},
		{"/tokens/x", true},
		{"/tokens/x/y", true},
		{"/tokens", true},
		{"/Tokens/X", true},
		{"/tokensx", false},
		{"/admin", true},
		{"/admin/", true},
		{"/admin/x", true},
		{"/ADMIN", true},
		{"/administrator", false},
		{"/", false},
	}
	for _, tt := range tests {
		if got := b.Denies(tt.path); got != tt.want {
			t.Errorf("Denies(%q) = %v, want %v", tt.path, got, tt.want)
		}
		if got := DeniesPath(b.DenyPaths, tt.path); got != tt.want {
			t.Errorf("DeniesPath(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
	// Case folds per segment with Unicode simple folding: final and
	// ordinary Greek sigma are one letter; boundaries are kept.
	sigma := Binding{DenyPaths: []string{"/ςx"}} // final sigma
	for _, tt := range []struct {
		path string
		want bool
	}{
		{"/σx", true},    // ordinary sigma: same path
		{"/ΣX", true},    // capital sigma
		{"/σx/", true},   // trailing slash
		{"/σx/y", true},  // descendant
		{"/σxy", false},  // sibling sharing a prefix
		{"/σ", false},    // parent
		{"/a/σx", false}, // same segment elsewhere
	} {
		if got := sigma.Denies(tt.path); got != tt.want {
			t.Errorf("deny %q: Denies(%q) = %v, want %v", sigma.DenyPaths[0], tt.path, got, tt.want)
		}
	}
	if got := DeniesPath([]string{"/a/σ/"}, "/A/ς/b"); !got {
		t.Error("deny /a/σ/: DeniesPath(/A/ς/b) = false, want true")
	}
	// Dotted and dotless I: EqualFold alone misses them; lower or upper
	// casing makes them equal to i or I, so the deny holds.
	for _, tt := range []struct{ deny, path string }{
		{"/i", "/\u0130"},    // İ lowers to i
		{"/\u0130", "/i"},    // and the other way
		{"/i", "/\u0130/x"},  // descendant
		{"/I", "/\u0131"},    // ı uppers to I
		{"/i", "/\u0131"},    // and so to i through I
		{"/\u0131/", "/I/x"}, // deny entry with a trailing slash
		{"/admin", "/adm\u0130n"},
		{"/admin", "/adm\u0131n/x"},
	} {
		if !DeniesPath([]string{tt.deny}, tt.path) {
			t.Errorf("DeniesPath(%q, %q) = false, want true", tt.deny, tt.path)
		}
	}
	// Only simple folding equates theta symbol and capital theta symbol:
	// lower and upper casing keep them apart.
	if !DeniesPath([]string{"/\u03d1"}, "/\u03f4/x") {
		t.Error(`DeniesPath("/ϑ", "/ϴ/x") = false, want true`)
	}
	if DeniesPath([]string{"/i"}, "/\u0130x") {
		t.Error(`DeniesPath("/i", "/İx") = true, want false: a sibling`)
	}
	if (Binding{}).Denies("/anything") {
		t.Error("empty binding denies a path")
	}
}
