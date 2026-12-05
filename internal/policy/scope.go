// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// DefaultTokenPrefix starts every token whose grant has no token_prefix.
const DefaultTokenPrefix = "crz_"

// scopeName is one to four "/"-separated segments of at most 64 bytes.
var scopeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,3}$`)

// Scope is the content of one named scope: the grants a client holding it
// may ask tokens for.
type Scope struct {
	Grants []Grant `json:"grants"`
}

// ValidScopeName reports whether s is a scope name such as "laptop-dev" or
// "pool/owner/repo".
func ValidScopeName(s string) bool {
	return scopeName.MatchString(s)
}

// ParseScope decodes a scope and checks its shape. The decoding is strict:
// unknown members, member names that differ only in case, duplicate member
// names and trailing data are errors. It does not look at secrets; call
// Validate for that.
func ParseScope(b []byte) (Scope, error) {
	var s Scope
	if err := json.Unmarshal(b, &s, json.RejectUnknownMembers(true)); err != nil {
		return Scope{}, fmt.Errorf("policy: %w", err)
	}
	if err := s.validateShape(); err != nil {
		return Scope{}, err
	}
	return s, nil
}

// validateShape checks everything that needs no secret and sets each
// grant's TTL.
func (s *Scope) validateShape() error {
	if len(s.Grants) == 0 {
		return fmt.Errorf("policy: grants: must have at least one grant")
	}
	envs := map[string]bool{}
	for i := range s.Grants {
		g := &s.Grants[i]
		at := fmt.Sprintf("grants[%d]", i)
		if err := g.validate(at); err != nil {
			return err
		}
		if envs[g.Env] {
			return fmt.Errorf("policy: %s.env: duplicate env %q in scope", at, g.Env)
		}
		envs[g.Env] = true
	}
	return nil
}

// Validate checks the scope against the secrets it names. secrets returns
// the binding of a secret and whether it exists. Every grant's secret must
// exist and have a destination host, every rule host must be a host of
// that secret, and no rule path may be a deny path of the secret or lie
// inside one. A broad rule such as "/" is fine: the proxy applies the deny
// paths again on each request.
func (s *Scope) Validate(secrets func(name string) (Binding, bool)) error {
	if err := s.validateShape(); err != nil {
		return err
	}
	for i, g := range s.Grants {
		at := fmt.Sprintf("grants[%d]", i)
		b, ok := secrets(g.Secret)
		if !ok {
			return fmt.Errorf("policy: %s.secret: secret %q does not exist", at, g.Secret)
		}
		if len(b.Hosts) == 0 {
			return fmt.Errorf("policy: %s.secret: secret %q has no destination host", at, g.Secret)
		}
		for j, r := range g.Allow {
			if !slices.Contains(b.Hosts, r.Host) {
				return fmt.Errorf("policy: %s.allow[%d].host: %q is not a host of secret %q", at, j, r.Host, g.Secret)
			}
			for k, p := range r.Paths {
				if b.Denies(p) {
					return fmt.Errorf("policy: %s.allow[%d].paths[%d]: %q is a deny path of secret %q or inside one", at, j, k, p, g.Secret)
				}
			}
		}
	}
	return nil
}

// validLocalLogin reports whether p is a path under the home directory:
// "~/" followed by one or more segments, none of them empty, "." or "..".
func validLocalLogin(p string) bool {
	rest, ok := strings.CutPrefix(p, "~/")
	if !ok {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}
