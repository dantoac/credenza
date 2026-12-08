// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestParseAndRewrite(t *testing.T) {
	cases := []struct {
		in, token, want string
		ok              bool
	}{
		{"token crz_A", "crz_A", "token REAL", true},
		{"Bearer ex_oat01-B", "ex_oat01-B", "Bearer REAL", true},
		{"bearer crz_C", "crz_C", "bearer REAL", true},
		{"Basic " + b64("x-access-token:crz_D"), "crz_D", "Basic " + b64("x-access-token:REAL"), true},
		{"Basic " + b64(":crz_E"), "", "", false}, // empty user: GitHub rejects it (R: git item 4)
		{"Basic " + b64("crz_F"), "", "", false},  // no colon
		{"Basic !!!", "", "", false},
		{"Digest x", "", "", false},
		{"token", "", "", false},
		{"token a b", "", "", false},
		// Cases beyond the plan list.
		{"TOKEN crz_G", "crz_G", "TOKEN REAL", true},
		{"basic " + b64("u:crz_H"), "crz_H", "basic " + b64("u:REAL"), true},
		{"Basic " + b64("u:a:b"), "a:b", "Basic " + b64("u:REAL"), true},                   // RFC 7617: split at the first colon
		{"Basic " + b64("x-access-token:"), "", "", false},                                 // empty password
		{"Basic " + b64("u:a b"), "", "", false},                                           // whitespace in the password
		{"Basic " + b64("u\r\n:crz_I"), "", "", false},                                     // control bytes in the user
		{"Basic " + b64("x access:crz_S"), "crz_S", "Basic " + b64("x access:REAL"), true}, // RFC 7617 allows a space in the user
		{"Basic dTpm\r\nYnRfSw==", "", "", false},                                          // base64 decoding skips CR and LF
		{"Basic dTpmYnRfSx==", "", "", false},                                              // non-zero padding bits: Strict
		{"Basic " + b64("u\x7f:crz_T"), "", "", false},                                     // DEL in the user
		{"Basic " + base64.RawStdEncoding.EncodeToString([]byte("u:crz_J")), "", "", false},
		{"Basic", "", "", false},
		{"Basic ", "", "", false},
		{"Basic " + b64("u:crz_K") + " x", "", "", false},
		{"token ", "", "", false},
		{"token  crz_L", "", "", false},
		{" token crz_M", "", "", false},
		{"token crz_N ", "", "", false},
		{"token\tcrz_O", "", "", false},
		{"token crz_P\x7f", "", "", false},
		{"Bearer crz_Q\r\nX-Evil: 1", "", "", false},
		{"Bearerx crz_R", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			c, ok := ParseAuthorization(tc.in)
			if ok != tc.ok {
				t.Fatalf("ParseAuthorization(%q) ok = %v, want %v", tc.in, ok, tc.ok)
			}
			if !ok {
				if c != (Cred{}) {
					t.Fatalf("ParseAuthorization(%q) = %+v on failure, want zero Cred", tc.in, c)
				}
				return
			}
			if c.Token != tc.token {
				t.Fatalf("Token = %q, want %q", c.Token, tc.token)
			}
			if got := c.WithSecret("REAL"); got != tc.want {
				t.Fatalf("WithSecret = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseKeepsSchemeAndUser(t *testing.T) {
	cases := []struct {
		in   string
		want Cred
	}{
		{"token crz_A", Cred{Scheme: "token", Token: "crz_A"}},
		{"BeArEr crz_B", Cred{Scheme: "BeArEr", Token: "crz_B"}},
		{"Basic " + b64("x-access-token:crz_C"), Cred{Scheme: "Basic", User: "x-access-token", Token: "crz_C"}},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			c, ok := ParseAuthorization(tc.in)
			if !ok || c != tc.want {
				t.Fatalf("ParseAuthorization(%q) = %+v, %v, want %+v, true", tc.in, c, ok, tc.want)
			}
		})
	}
}

func TestFindCredential(t *testing.T) {
	live := map[string]bool{"crz_live1": true, "crz_live2": true}
	lookup := func(tok string) bool { return live[tok] }
	cases := []struct {
		name   string
		header http.Header
		want   Found
		none   bool // the error is errNoCredential
		bad    bool // another error
	}{
		{"authorization", http.Header{"Authorization": {"token crz_live1"}},
			Found{Header: "Authorization", Cred: Cred{Scheme: "token", Token: "crz_live1"}}, false, false},
		{"basic", http.Header{"Authorization": {basic("x-access-token", "crz_live1")}},
			Found{Header: "Authorization", Cred: Cred{Scheme: "Basic", User: "x-access-token", Token: "crz_live1"}}, false, false},
		{"x-api-key raw", http.Header{"X-Api-Key": {"crz_live1"}},
			Found{Header: "X-Api-Key", Cred: Cred{Token: "crz_live1"}}, false, false},
		{"x-auth-key raw", http.Header{"X-Auth-Key": {"crz_live1"}, "X-Auth-Email": {"owner@example.com"}},
			Found{Header: "X-Auth-Key", Cred: Cred{Token: "crz_live1"}}, false, false},
		{"dead authorization, live x-api-key", http.Header{"Authorization": {"token crz_dead"}, "X-Api-Key": {"crz_live1"}},
			Found{Header: "X-Api-Key", Cred: Cred{Token: "crz_live1"}}, false, false},
		{"unrelated authorization, live x-api-key", http.Header{"Authorization": {"Digest x"}, "X-Api-Key": {"crz_live1"}},
			Found{Header: "X-Api-Key", Cred: Cred{Token: "crz_live1"}}, false, false},
		{"no credential header", http.Header{"X-Auth-Email": {"owner@example.com"}}, Found{}, true, false},
		{"empty header", http.Header{}, Found{}, true, false},
		{"two authorization values", http.Header{"Authorization": {"token crz_live1", "token crz_live1"}}, Found{}, false, true},
		{"two x-api-key values", http.Header{"X-Api-Key": {"crz_live1", "crz_dead"}}, Found{}, false, true},
		{"two live tokens", http.Header{"Authorization": {"token crz_live1"}, "X-Api-Key": {"crz_live2"}}, Found{}, false, true},
		{"same live token twice", http.Header{"Authorization": {"token crz_live1"}, "X-Api-Key": {"crz_live1"}}, Found{}, false, true},
		{"dead token", http.Header{"Authorization": {"token crz_dead"}}, Found{}, false, true},
		{"unparsable authorization", http.Header{"Authorization": {"Digest crz_live1"}}, Found{}, false, true},
		{"x-api-key with a space", http.Header{"X-Api-Key": {"crz_live1 x"}}, Found{}, false, true},
		{"x-api-key with a control byte", http.Header{"X-Api-Key": {"crz_live1\x7f"}}, Found{}, false, true},
		{"empty x-api-key", http.Header{"X-Api-Key": {""}}, Found{}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FindCredential(tc.header, lookup)
			switch {
			case tc.none:
				if !errors.Is(err, errNoCredential) {
					t.Fatalf("FindCredential = %+v, %v, want errNoCredential", got, err)
				}
			case tc.bad:
				if err == nil || errors.Is(err, errNoCredential) {
					t.Fatalf("FindCredential = %+v, %v, want an error other than errNoCredential", got, err)
				}
			default:
				if err != nil || got != tc.want {
					t.Fatalf("FindCredential = %+v, %v, want %+v", got, err, tc.want)
				}
			}
			if err != nil && got != (Found{}) {
				t.Fatalf("FindCredential = %+v on error, want zero Found", got)
			}
		})
	}
}

func TestWithSecretRawValue(t *testing.T) {
	if got := (Cred{Token: "crz_A"}).WithSecret("REAL"); got != "REAL" {
		t.Errorf("WithSecret with no scheme = %q, want the secret alone", got)
	}
}
