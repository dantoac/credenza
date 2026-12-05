// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/dantoac/credenza/internal/policy"
)

// Cred is a credential found in one credential header value.
type Cred struct {
	Scheme string // Authorization only, as sent: "token", "Bearer" or "Basic" (case kept); empty for a raw value
	User   string // Basic only
	Token  string // the candidate temporary token
}

// Found is the credential of a request and the header it came in, one of
// policy.CredentialHeaders.
type Found struct {
	Header string
	Cred   Cred
}

// errNoCredential is FindCredential's error for a request with no
// credential header at all.
var errNoCredential = errors.New("no credential header")

// FindCredential returns the one credential of h that holds a live token,
// as lookup reports. It walks policy.CredentialHeaders: Authorization is
// parsed with ParseAuthorization, the others hold the raw token, printable
// with no space. A header with more than one value, no candidate holding
// a live token or more than one (even the same token twice) is an error;
// a value that does not parse is not a candidate.
func FindCredential(h http.Header, lookup func(tok string) bool) (Found, error) {
	var found []Found
	present := false
	for _, name := range policy.CredentialHeaders {
		vals := h.Values(name)
		if len(vals) == 0 {
			continue
		}
		present = true
		if len(vals) > 1 {
			return Found{}, errors.New(name + ": more than one value")
		}
		var c Cred
		if name == "Authorization" {
			var ok bool
			if c, ok = ParseAuthorization(vals[0]); !ok {
				continue
			}
		} else {
			if !printable(vals[0]) {
				continue
			}
			c = Cred{Token: vals[0]}
		}
		if lookup(c.Token) {
			found = append(found, Found{Header: name, Cred: c})
		}
	}
	switch {
	case !present:
		return Found{}, errNoCredential
	case len(found) == 0:
		return Found{}, errors.New("no live token")
	case len(found) > 1:
		return Found{}, errors.New("live tokens in more than one header")
	}
	return found[0], nil
}

// presentedTokens returns the token text of every credential header value
// of h that parses as FindCredential parses it, live or not; the caller
// checks liveness.
func presentedTokens(h http.Header) []string {
	var toks []string
	for _, name := range policy.CredentialHeaders {
		for _, v := range h.Values(name) {
			if name == "Authorization" {
				if c, ok := ParseAuthorization(v); ok {
					toks = append(toks, c.Token)
				}
			} else if printable(v) {
				toks = append(toks, v)
			}
		}
	}
	return toks
}

// ParseAuthorization accepts "token T", "Bearer T" (scheme case-insensitive)
// and "Basic base64(user:T)" with a non-empty user; anything else returns false.
// The scheme and the credential are separated by exactly one space, stricter
// than the 1*SP of RFC 9110 section 11.4: gh, git and the Anthropic SDK send
// one, and anything else fails closed. The token holds no whitespace or
// control bytes; the Basic user holds no control bytes (RFC 7617).
func ParseAuthorization(v string) (Cred, bool) {
	scheme, rest, found := strings.Cut(v, " ")
	// Checked before decoding: base64 decoding skips CR and LF.
	if !found || !printable(rest) {
		return Cred{}, false
	}
	switch {
	case strings.EqualFold(scheme, "token"), strings.EqualFold(scheme, "Bearer"):
		return Cred{Scheme: scheme, Token: rest}, true
	case strings.EqualFold(scheme, "Basic"):
		raw, err := base64.StdEncoding.Strict().DecodeString(rest)
		if err != nil {
			return Cred{}, false
		}
		// RFC 7617: the user-id cannot contain a colon, the password can.
		user, token, found := strings.Cut(string(raw), ":")
		if !found || user == "" || hasControl(user) || !printable(token) {
			return Cred{}, false
		}
		return Cred{Scheme: scheme, User: user, Token: token}, true
	}
	return Cred{}, false
}

// WithSecret returns the header value with the token replaced by secret,
// same scheme; Basic keeps User and re-encodes user:secret with
// base64.StdEncoding. With no scheme (a raw header) it is secret alone.
func (c Cred) WithSecret(secret string) string {
	switch {
	case c.Scheme == "":
		return secret
	case strings.EqualFold(c.Scheme, "Basic"):
		return c.Scheme + " " + base64.StdEncoding.EncodeToString([]byte(c.User+":"+secret))
	}
	return c.Scheme + " " + secret
}

// credential returns the part of WithSecret(secret) that carries the
// secret: the value without its scheme.
func (c Cred) credential(secret string) string {
	v := c.WithSecret(secret)
	if c.Scheme == "" {
		return v
	}
	return strings.TrimPrefix(v, c.Scheme+" ")
}

// printable reports whether s is non-empty and holds only bytes above space,
// other than DEL.
func printable(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			return false
		}
	}
	return !hasControl(s)
}

// hasControl reports whether s holds a byte below space or DEL.
func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] == 0x7f {
			return true
		}
	}
	return false
}
