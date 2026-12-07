// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package policy holds the rules of credenza: scopes (the grants a client
// may ask tokens for), destination-bound secrets (Binding) and which host,
// method and path each grant's token may reach. Every error starts with
// "policy: ".
package policy

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Grant is one secret a scope's holders may use through a temporary token.
type Grant struct {
	Env         string        `json:"env"`                   // ^[A-Z_][A-Z0-9_]{0,63}$, unique per scope
	Secret      string        `json:"secret"`                // store.ValidSecretName rules
	TTLText     string        `json:"ttl"`                   // time.ParseDuration, 0 < ttl <= 24h
	TokenPrefix string        `json:"token_prefix"`          // optional, ^[A-Za-z0-9_-]{0,32}$, empty means DefaultTokenPrefix
	Allow       []Rule        `json:"allow"`                 // at least one
	Unset       []string      `json:"unset,omitempty"`       // variable names (ValidEnv) the client removes from the task environment
	LocalLogin  []string      `json:"local_login,omitempty"` // paths starting "~/", no ".." segment
	TTL         time.Duration `json:"-"`                     // set by validation
}

// Rule allows requests to one host with the listed methods and paths.
type Rule struct {
	Host    string   `json:"host"`    // see ValidHost
	Methods []string `json:"methods"` // subset of GET HEAD POST PUT PATCH DELETE, at least one
	Paths   []string `json:"paths"`   // at least one; ending "/" = prefix, otherwise exact
}

const maxTTL = 24 * time.Hour

var (
	envName     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	secretName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`) // same as store.ValidSecretName
	tokenPrefix = regexp.MustCompile(`^[A-Za-z0-9_-]{0,32}$`)
	hostName    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	methods     = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
)

// ValidEnv reports whether s is a grant env name, ^[A-Z_][A-Z0-9_]{0,63}$.
func ValidEnv(s string) bool {
	return envName.MatchString(s)
}

// ValidHost reports whether s is a lowercase DNS name with at least one
// dot, at most 253 bytes, no port, no trailing dot and not an IP literal.
// An all-digit last label is refused too, so short IPv4 forms such as
// "127.1", which netip.ParseAddr does not parse, are not names.
func ValidHost(s string) bool {
	if len(s) > 253 || !hostName.MatchString(s) {
		return false
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err != nil
}

// Allows reports whether a request to host with method and cleanPath (the
// result of CleanRequestPath) matches r: a rule path ending in "/" is a
// prefix, any other must equal cleanPath, case-sensitive (see allowsPath).
func (r Rule) Allows(host, method, cleanPath string) bool {
	return host == r.Host && slices.Contains(r.Methods, method) && allowsPath(r.Paths, cleanPath)
}

// validate checks g and sets g.TTL. at names the grant in errors.
func (g *Grant) validate(at string) error {
	if !envName.MatchString(g.Env) {
		return fmt.Errorf("policy: %s.env: must match %s", at, envName)
	}
	if !secretName.MatchString(g.Secret) {
		return fmt.Errorf("policy: %s.secret: must match %s", at, secretName)
	}
	ttl, err := time.ParseDuration(g.TTLText)
	if err != nil {
		return fmt.Errorf("policy: %s.ttl: %w", at, err)
	}
	if ttl <= 0 || ttl > maxTTL {
		return fmt.Errorf("policy: %s.ttl: must be > 0 and <= 24h", at)
	}
	g.TTL = ttl
	if !tokenPrefix.MatchString(g.TokenPrefix) {
		return fmt.Errorf("policy: %s.token_prefix: must match %s", at, tokenPrefix)
	}
	if len(g.Allow) == 0 {
		return fmt.Errorf("policy: %s.allow: must have at least one rule", at)
	}
	for j, r := range g.Allow {
		if err := r.validate(fmt.Sprintf("%s.allow[%d]", at, j)); err != nil {
			return err
		}
	}
	for j, name := range g.Unset {
		if !envName.MatchString(name) {
			return fmt.Errorf("policy: %s.unset[%d]: %q must match %s", at, j, name, envName)
		}
	}
	if slices.Contains(g.Unset, g.Env) {
		return fmt.Errorf("policy: %s.unset: names the grant's own env %s", at, g.Env)
	}
	for j, p := range g.LocalLogin {
		if !ValidLocalLogin(p) {
			return fmt.Errorf("policy: %s.local_login[%d]: %q must start with \"~/\" and have no \"..\" segment", at, j, p)
		}
	}
	return nil
}

func (r Rule) validate(at string) error {
	if !ValidHost(r.Host) {
		return fmt.Errorf("policy: %s.host: %q must be a lowercase DNS name with a dot, no port, not an IP address", at, r.Host)
	}
	if len(r.Methods) == 0 {
		return fmt.Errorf("policy: %s.methods: must have at least one method", at)
	}
	for k, m := range r.Methods {
		if !slices.Contains(methods, m) {
			return fmt.Errorf("policy: %s.methods[%d]: %q must be one of %v", at, k, m, methods)
		}
	}
	if len(r.Paths) == 0 {
		return fmt.Errorf("policy: %s.paths: must have at least one path", at)
	}
	for k, p := range r.Paths {
		if err := checkPolicyPath(p); err != nil {
			return fmt.Errorf("policy: %s.paths[%d]: %q %w", at, k, p, err)
		}
	}
	return nil
}
