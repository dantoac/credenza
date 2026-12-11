// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

// leaseID is the form of a lease identifier; it goes into a request path.
var leaseID = regexp.MustCompile(`^ls_[A-Za-z0-9_-]+$`)

// MintRequest is the body of POST /v1/leases. An empty Scope asks for the
// client's default scope; Presenters are the clients that may present the
// tokens, none meaning the client itself.
type MintRequest struct {
	Scope      string   `json:"scope,omitempty"`
	Envs       []string `json:"envs,omitempty"`
	Presenters []string `json:"presenters,omitempty"`
}

// Token is a surrogate for one secret of a scope: Value stands in for the
// real credential only at the destination the secret is bound to. It is
// still the bearer of that access, so formatting a Token never shows it.
type Token struct {
	Env     string            `json:"env"`
	Value   string            `json:"token"`
	Type    string            `json:"type"`
	Profile string            `json:"profile,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
}

// String omits the value, so a Token in a log or an error does not leak.
func (t Token) String() string { return fmt.Sprintf("token(env=%s type=%s)", t.Env, t.Type) }

// GoString is String, for %#v.
func (t Token) GoString() string { return t.String() }

// Lease is the answer of POST /v1/leases.
type Lease struct {
	ID         string    `json:"lease"`
	Expires    time.Time `json:"expires"`
	Tokens     []Token   `json:"tokens"`
	Unset      []string  `json:"unset"`
	LocalLogin []string  `json:"local_login"`
}

// LeaseInfo describes one live lease of the client.
type LeaseInfo struct {
	ID         string    `json:"lease"`
	Scope      string    `json:"scope"`
	Presenters []string  `json:"presenters"`
	Expires    time.Time `json:"expires"`
}

// Mint asks POST /v1/leases.
func (c *Client) Mint(ctx context.Context, req MintRequest) (*Lease, error) {
	var l Lease
	if err := c.Do(ctx, http.MethodPost, "/v1/leases", req, &l); err != nil {
		return nil, err
	}
	if !leaseID.MatchString(l.ID) {
		return nil, &BadAnswerError{URL: c.base, Err: fmt.Errorf("lease identifier %q is not valid", printable(l.ID, 40))}
	}
	return &l, nil
}

// Leases asks GET /v1/leases: the client's own live leases.
func (c *Client) Leases(ctx context.Context) ([]LeaseInfo, error) {
	var out []LeaseInfo
	if err := c.Do(ctx, http.MethodGet, "/v1/leases", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Renew asks POST /v1/leases/{id}/renew and returns the new expiry.
func (c *Client) Renew(ctx context.Context, id string) (time.Time, error) {
	if !leaseID.MatchString(id) {
		return time.Time{}, fmt.Errorf("lease identifier %q is not valid", printable(id, 40))
	}
	var out struct {
		Expires time.Time `json:"expires"`
	}
	if err := c.Do(ctx, http.MethodPost, "/v1/leases/"+id+"/renew", nil, &out); err != nil {
		return time.Time{}, err
	}
	return out.Expires, nil
}

// Revoke asks DELETE /v1/leases/{id}.
func (c *Client) Revoke(ctx context.Context, id string) error {
	if !leaseID.MatchString(id) {
		return fmt.Errorf("lease identifier %q is not valid", printable(id, 40))
	}
	return c.Do(ctx, http.MethodDelete, "/v1/leases/"+id, nil, nil)
}
