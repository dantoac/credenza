// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
)

// SecretInfo is the public description of an assigned secret: where it is
// bound and what kind it is, never its value.
type SecretInfo struct {
	Name    string            `json:"name"`
	Hosts   []string          `json:"hosts"`
	Header  string            `json:"header"`
	Type    string            `json:"type"`
	Profile string            `json:"profile,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
}

// Secrets asks GET /v1/secrets: the secrets assigned to the client, which
// needs the scopes permission.
func (c *Client) Secrets(ctx context.Context) ([]SecretInfo, error) {
	var out []SecretInfo
	if err := c.Do(ctx, http.MethodGet, "/v1/secrets", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetScopes asks PUT /v1/scopes: scopes, by name and in the scope JSON
// format of docs/policy.md, becomes the whole set under the client's
// prefix. A nil map is refused here, as the server refuses a missing
// member; an empty one empties the set. It returns the server's diff.
func (c *Client) SetScopes(ctx context.Context, scopes map[string]json.RawMessage) ([]string, error) {
	if scopes == nil {
		return nil, fmt.Errorf("SetScopes needs a scopes map; an empty one empties the set")
	}
	var out struct {
		Diff []string `json:"diff"`
	}
	if err := c.Do(ctx, http.MethodPut, "/v1/scopes", map[string]any{"scopes": scopes}, &out); err != nil {
		return nil, err
	}
	return out.Diff, nil
}

// HostSpec is one host client of PUT /v1/hosts: a name under the client's
// host prefix and the networks it may connect from.
type HostSpec struct {
	Name string   `json:"name"`
	From []string `json:"from"`
}

// HostsResult is the answer of PUT /v1/hosts. Created maps the name of
// each host client the call created to its proxy secret, which the server
// shows once; Warning is set when the change is in force but its backup or
// audit write failed.
type HostsResult struct {
	Created map[string]string `json:"created"`
	Warning string            `json:"warning,omitempty"`
}

// String lists the names created and no secret.
func (r HostsResult) String() string {
	names := make([]string, 0, len(r.Created))
	for n := range r.Created {
		names = append(names, n)
	}
	sort.Strings(names)
	return fmt.Sprintf("hosts created %v", names)
}

// GoString is String, for %#v.
func (r HostsResult) GoString() string { return r.String() }

// SetHosts asks PUT /v1/hosts: hosts becomes the whole set of host clients
// the caller created under its prefix. A nil slice is refused here; an
// empty one empties the set.
func (c *Client) SetHosts(ctx context.Context, hosts []HostSpec) (*HostsResult, error) {
	if hosts == nil {
		return nil, fmt.Errorf("SetHosts needs a hosts slice; an empty one empties the set")
	}
	var out HostsResult
	if err := c.Do(ctx, http.MethodPut, "/v1/hosts", map[string]any{"hosts": hosts}, &out); err != nil {
		return nil, err
	}
	if out.Created == nil {
		out.Created = map[string]string{}
	}
	return &out, nil
}

// RekeyHost asks POST /v1/hosts/{name}/rekey: a new proxy secret for one of
// the host clients the caller created. The warning is the server's, as in
// HostsResult.
func (c *Client) RekeyHost(ctx context.Context, name string) (secret, warning string, err error) {
	var out struct {
		ProxySecret string `json:"proxy_secret"`
		Warning     string `json:"warning"`
	}
	if err := c.Do(ctx, http.MethodPost, "/v1/hosts/"+url.PathEscape(name)+"/rekey", nil, &out); err != nil {
		return "", "", err
	}
	return out.ProxySecret, out.Warning, nil
}
