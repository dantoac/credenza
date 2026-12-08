// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"slices"
)

// CredentialHeaders are the request headers a secret may travel in. The
// list is fixed in code so a scope cannot choose where a credential goes.
// Authorization carries a scheme; the others carry the raw value.
// X-Auth-Key is the Cloudflare global API key, sent next to X-Auth-Email,
// which is not a secret and is never rewritten.
var CredentialHeaders = []string{"Authorization", "X-Api-Key", "X-Auth-Key"}

// Binding ties a secret to where it may be sent: the destination hosts,
// the header that carries it and the paths that never receive it. A scope
// only narrows a binding, never widens it.
type Binding struct {
	Hosts     []string `json:"hosts"`                // see ValidHost; may be empty until the secret is bound
	Header    string   `json:"header"`               // one of CredentialHeaders
	DenyPaths []string `json:"deny_paths,omitempty"` // each covers itself and its subtree, case-folded; see DeniesPath
}

// Validate checks the binding. An empty host list is valid: a secret with
// no destination cannot be used by any scope (see Scope.Validate).
func (b Binding) Validate() error {
	seen := map[string]bool{}
	for i, h := range b.Hosts {
		if !ValidHost(h) {
			return fmt.Errorf("policy: hosts[%d]: %q must be a lowercase DNS name with a dot, no port, not an IP address", i, h)
		}
		if seen[h] {
			return fmt.Errorf("policy: hosts[%d]: duplicate host %q", i, h)
		}
		seen[h] = true
	}
	if !slices.Contains(CredentialHeaders, b.Header) {
		return fmt.Errorf("policy: header: %q must be one of %v", b.Header, CredentialHeaders)
	}
	for i, p := range b.DenyPaths {
		if err := checkPolicyPath(p); err != nil {
			return fmt.Errorf("policy: deny_paths[%d]: %q %w", i, p, err)
		}
	}
	return nil
}

// Denies reports whether cleanPath (the result of CleanRequestPath) is a
// path the secret must never reach: see DeniesPath.
func (b Binding) Denies(cleanPath string) bool {
	return DeniesPath(b.DenyPaths, cleanPath)
}
