// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DefaultMargin is how long before the access token expires a profile
// with no margin renews it.
const DefaultMargin = 5 * time.Minute

const (
	maxClientID    = 128
	maxExtra       = 8
	maxLifetime    = 24 * time.Hour
	maxMargin      = time.Hour
	maxMeta        = 8
	maxMetaValue   = 256
	lifetimeExpIn  = "expires_in"
	lifetimeJWTExp = "jwt-exp"
)

var (
	profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	metaKey     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	authScheme  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}$`)
)

// reservedExtra are body members the refresh request sets itself.
var reservedExtra = []string{"grant_type", "client_id", "refresh_token"}

// Profile says how to renew the access token of a renewable secret with
// an OAuth refresh token (RFC 6749, section 6), and what the proxy does
// when the agent tries to renew on its own. A profile never widens where
// a secret goes: the hosts that receive the access token are those of the
// secret's binding, and the token URL host is contacted by credenza only.
type Profile struct {
	TokenURL         string            `json:"token_url"`                    // https, no port, user, query or fragment
	ClientID         string            `json:"client_id"`                    // public application identifier
	Encoding         string            `json:"encoding"`                     // "json" or "form"
	Extra            map[string]string `json:"extra,omitempty"`              // fixed members added to the request body
	Scheme           string            `json:"scheme"`                       // such as "Bearer"
	Lifetime         []string          `json:"lifetime"`                     // "expires_in", "jwt-exp" or a Go duration; first that gives a value wins
	MarginText       string            `json:"margin,omitempty"`             // Go duration; empty is DefaultMargin
	AgentRefresh     string            `json:"agent_refresh,omitempty"`      // "", "stub" or "deny"
	AgentRefreshPath string            `json:"agent_refresh_path,omitempty"` // absolute path on the token URL host
	Meta             []string          `json:"meta,omitempty"`               // public metadata keys a secret must carry
}

// Redacted returns a copy of p whose Extra values are replaced by
// redactedValue. Extra holds fixed members of the refresh request, and a
// confidential client may keep a credential there, so no API answer or
// CLI output carries those values.
func (p Profile) Redacted() Profile {
	out := p
	if len(p.Extra) > 0 {
		out.Extra = make(map[string]string, len(p.Extra))
		for k := range p.Extra {
			out.Extra[k] = redactedValue
		}
	}
	return out
}

// redactedValue replaces a profile extra value in output.
const redactedValue = "<redacted>"

// builtinProfiles are the profiles compiled into credenza. Their names
// are reserved: a stored profile cannot use them.
var builtinProfiles = map[string]Profile{
	"chatgpt-codex": {
		TokenURL: "https://auth.openai.com/oauth/token",
		// Public application identifier: the CLIENT_ID constant in
		// github.com/openai/codex, tag rust-v0.174.0, file
		// codex-rs/login/src/auth/manager.rs.
		ClientID:         "app_EMoamEEZ73f0CkXaXp7hrann",
		Encoding:         "json",
		Scheme:           "Bearer",
		Lifetime:         []string{lifetimeJWTExp, lifetimeExpIn},
		MarginText:       "5m",
		AgentRefresh:     "stub",
		AgentRefreshPath: "/oauth/token",
		Meta:             []string{"account_id"},
	},
}

// BuiltinProfile returns a copy of the built-in profile called name.
func BuiltinProfile(name string) (Profile, bool) {
	p, ok := builtinProfiles[name]
	if !ok {
		return Profile{}, false
	}
	return p.clone(), true
}

// BuiltinProfileNames returns the names of the built-in profiles, sorted.
func BuiltinProfileNames() []string {
	return slices.Sorted(maps.Keys(builtinProfiles))
}

func (p Profile) clone() Profile {
	p.Extra = maps.Clone(p.Extra)
	p.Lifetime = slices.Clone(p.Lifetime)
	p.Meta = slices.Clone(p.Meta)
	return p
}

// ValidProfileName reports whether s is usable as a profile name.
func ValidProfileName(s string) bool {
	return profileName.MatchString(s)
}

// ValidMetaKey reports whether s is usable as a metadata key, such as
// "account_id".
func ValidMetaKey(s string) bool {
	return metaKey.MatchString(s)
}

// ParseProfile decodes a profile and validates it. The decoding is
// strict, as in ParseScope.
func ParseProfile(b []byte) (Profile, error) {
	var p Profile
	if err := json.Unmarshal(b, &p, json.RejectUnknownMembers(true)); err != nil {
		return Profile{}, fmt.Errorf("policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// Margin returns how long before expiry the access token is renewed:
// MarginText, or DefaultMargin when it is empty or not a valid margin
// (Validate rejects the latter).
func (p Profile) Margin() time.Duration {
	d, err := time.ParseDuration(p.MarginText)
	if err != nil || d <= 0 || d > maxMargin {
		return DefaultMargin
	}
	return d
}

// TokenHost returns the host of TokenURL, or "" if it does not parse.
func (p Profile) TokenHost() string {
	u, err := url.Parse(p.TokenURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Validate checks every field of the profile.
func (p Profile) Validate() error {
	if err := checkTokenURL(p.TokenURL); err != nil {
		return fmt.Errorf("policy: token_url: %q %w", p.TokenURL, err)
	}
	if p.ClientID == "" || len(p.ClientID) > maxClientID || !printable(p.ClientID) {
		return fmt.Errorf("policy: client_id: must be 1 to %d printable ASCII bytes", maxClientID)
	}
	if p.Encoding != "json" && p.Encoding != "form" {
		return fmt.Errorf("policy: encoding: %q must be \"json\" or \"form\"", p.Encoding)
	}
	if len(p.Extra) > maxExtra {
		return fmt.Errorf("policy: extra: at most %d members", maxExtra)
	}
	for _, k := range slices.Sorted(maps.Keys(p.Extra)) {
		if slices.Contains(reservedExtra, k) {
			return fmt.Errorf("policy: extra: %q is set by the refresh request itself", k)
		}
		if k == "" || !printable(k) || !printable(p.Extra[k]) {
			return fmt.Errorf("policy: extra: %q: key and value must be printable ASCII and the key not empty", k)
		}
	}
	if !authScheme.MatchString(p.Scheme) {
		return fmt.Errorf("policy: scheme: %q must match %s", p.Scheme, authScheme)
	}
	if len(p.Lifetime) == 0 {
		return fmt.Errorf("policy: lifetime: must have at least one source")
	}
	for i, l := range p.Lifetime {
		if l == lifetimeExpIn || l == lifetimeJWTExp {
			continue
		}
		d, err := time.ParseDuration(l)
		if err != nil || d <= 0 || d > maxLifetime {
			return fmt.Errorf("policy: lifetime[%d]: %q must be %q, %q or a duration above 0 and at most %v", i, l, lifetimeExpIn, lifetimeJWTExp, maxLifetime)
		}
	}
	if p.MarginText != "" {
		d, err := time.ParseDuration(p.MarginText)
		if err != nil || d <= 0 || d > maxMargin {
			return fmt.Errorf("policy: margin: %q must be a duration above 0 and at most %v", p.MarginText, maxMargin)
		}
	}
	switch p.AgentRefresh {
	case "":
		if p.AgentRefreshPath != "" {
			return fmt.Errorf("policy: agent_refresh_path: must be empty when agent_refresh is empty")
		}
	case "stub", "deny":
		if p.AgentRefreshPath == "" {
			return fmt.Errorf("policy: agent_refresh_path: required when agent_refresh is %q", p.AgentRefresh)
		}
		if err := checkPolicyPath(p.AgentRefreshPath); err != nil {
			return fmt.Errorf("policy: agent_refresh_path: %q %w", p.AgentRefreshPath, err)
		}
		if strings.HasSuffix(p.AgentRefreshPath, "/") {
			return fmt.Errorf("policy: agent_refresh_path: %q must not end in \"/\"", p.AgentRefreshPath)
		}
	default:
		return fmt.Errorf("policy: agent_refresh: %q must be empty, \"stub\" or \"deny\"", p.AgentRefresh)
	}
	seen := map[string]bool{}
	for i, k := range p.Meta {
		if !ValidMetaKey(k) {
			return fmt.Errorf("policy: meta[%d]: %q must match %s", i, k, metaKey)
		}
		if seen[k] {
			return fmt.Errorf("policy: meta[%d]: duplicate key %q", i, k)
		}
		seen[k] = true
	}
	return nil
}

// checkTokenURL reports why s is not a usable token URL, or nil.
func checkTokenURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("does not parse")
	}
	switch {
	case u.Scheme != "https":
		return fmt.Errorf("must use https")
	case u.User != nil:
		return fmt.Errorf("must not have a user")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "?#"):
		return fmt.Errorf("must not have a query or fragment")
	case !ValidHost(u.Host):
		return fmt.Errorf("must have a lowercase DNS host with a dot, no port, not an IP address")
	}
	return nil
}

// CheckMeta checks the public metadata of a secret: at most 8 pairs, keys
// that ValidMetaKey accepts and values of 1 to 256 printable ASCII bytes.
func CheckMeta(m map[string]string) error {
	if len(m) > maxMeta {
		return fmt.Errorf("policy: meta: at most %d pairs", maxMeta)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if !ValidMetaKey(k) {
			return fmt.Errorf("policy: meta: key %q must match %s", k, metaKey)
		}
		if v := m[k]; v == "" || len(v) > maxMetaValue || !printable(v) {
			return fmt.Errorf("policy: meta %q: value must be 1 to %d printable ASCII bytes", k, maxMetaValue)
		}
	}
	return nil
}

// printable reports whether s is only printable ASCII, space included.
func printable(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
