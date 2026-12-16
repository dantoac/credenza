// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"

	"github.com/dantoac/credenza/internal/client"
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

// Precondition is what a writer read in a snapshot and names again when it
// writes: the store generation and its own writer id (the fingerprint of
// its key) and epoch. A write at another generation is refused with 409
// (read again); one with another writer id or epoch, or before the owner
// reauthorized the writer after a restore of the server's store, is
// refused with 403 (fenced: the writer must stop, not retry).
type Precondition struct {
	Generation  uint64 `json:"generation"`
	WriterID    string `json:"writer_id"`
	WriterEpoch uint64 `json:"writer_epoch"`
}

// SnapshotHost is a host client under the caller's host prefix that the
// caller created: its name, the networks it may connect from (empty: any)
// and its creator. It has no field for a proxy secret.
type SnapshotHost struct {
	Name      string   `json:"name"`
	From      []string `json:"from"`
	CreatedBy string   `json:"created_by"`
}

// ForeignHost is a client under the caller's host prefix that another
// principal created; the caller cannot change it.
type ForeignHost struct {
	Name      string `json:"name"`
	CreatedBy string `json:"created_by"`
}

// Snapshot is one consistent read of GET /v1/snapshot: the scopes under
// the caller's scope prefix, in the scope JSON format of docs/policy.md,
// with the SHA-256 of each as stored, the caller's hosts, the foreign
// hosts and the precondition to write them back.
type Snapshot struct {
	Precondition
	Scopes       map[string]json.RawMessage
	ScopeHashes  map[string]string
	Hosts        []SnapshotHost
	ForeignHosts []ForeignHost
}

// snapshotAnswer is the body of GET /v1/snapshot as sent. Pointers tell an
// absent member from a zero one; ProxySecret is read only to refuse an
// answer that carries one.
type snapshotAnswer struct {
	Generation   *uint64                    `json:"generation"`
	WriterID     *string                    `json:"writer_id"`
	WriterEpoch  *uint64                    `json:"writer_epoch"`
	Scopes       map[string]json.RawMessage `json:"scopes"`
	ScopeHashes  map[string]string          `json:"scope_hashes"`
	Hosts        []hostAnswer               `json:"hosts"`
	ForeignHosts []hostAnswer               `json:"foreign_hosts"`
}

type hostAnswer struct {
	Name        string   `json:"name"`
	From        []string `json:"from"`
	CreatedBy   string   `json:"created_by"`
	ProxySecret string   `json:"proxy_secret"`
}

// check validates the answer and returns the snapshot. Absent members,
// texts a terminal would interpret, invalid names or networks, malformed
// hashes and a proxy secret fail closed; the error never carries a value.
func (a *snapshotAnswer) check() (*Snapshot, error) {
	if a.Generation == nil || a.WriterID == nil || a.WriterEpoch == nil || a.Scopes == nil || a.Hosts == nil || a.ForeignHosts == nil {
		return nil, errors.New("the server sent a snapshot without generation, writer_id, writer_epoch, scopes, hosts or foreign_hosts")
	}
	if err := cleanText("writer_id", *a.WriterID, maxName); err != nil {
		return nil, err
	}
	if len(a.Scopes) > maxNames || len(a.Hosts) > maxNames || len(a.ForeignHosts) > maxNames {
		return nil, errors.New("the server sent too many scopes or hosts")
	}
	for name := range a.Scopes {
		if err := cleanText("a scope name", name, maxName); err != nil {
			return nil, err
		}
	}
	for name, h := range a.ScopeHashes {
		if _, ok := a.Scopes[name]; !ok || !planHash.MatchString(h) {
			return nil, errors.New("the server sent a scope hash that is not 64 hex digits of a scope it sent")
		}
	}
	snap := &Snapshot{
		Precondition: Precondition{Generation: *a.Generation, WriterID: *a.WriterID, WriterEpoch: *a.WriterEpoch},
		Scopes:       a.Scopes,
		ScopeHashes:  a.ScopeHashes,
		Hosts:        make([]SnapshotHost, 0, len(a.Hosts)),
		ForeignHosts: make([]ForeignHost, 0, len(a.ForeignHosts)),
	}
	if snap.ScopeHashes == nil {
		snap.ScopeHashes = map[string]string{}
	}
	for _, h := range a.Hosts {
		if err := h.check(); err != nil {
			return nil, err
		}
		for _, p := range h.From {
			if _, err := netip.ParsePrefix(p); err != nil {
				return nil, fmt.Errorf("the server sent the network %q, which is not a prefix", printable(p, 80))
			}
		}
		snap.Hosts = append(snap.Hosts, SnapshotHost{Name: h.Name, From: slices.Clone(h.From), CreatedBy: h.CreatedBy})
	}
	for _, h := range a.ForeignHosts {
		if err := h.check(); err != nil {
			return nil, err
		}
		snap.ForeignHosts = append(snap.ForeignHosts, ForeignHost{Name: h.Name, CreatedBy: h.CreatedBy})
	}
	return snap, nil
}

// check refuses a host whose name is not a client name, whose creator is
// not printable, or that carries a proxy secret.
func (h hostAnswer) check() error {
	if h.ProxySecret != "" {
		return errors.New("the server sent a proxy secret in a snapshot")
	}
	if !client.ValidName(h.Name) {
		return fmt.Errorf("the server sent the host name %q, which is not valid", printable(h.Name, 80))
	}
	return cleanText("created_by", h.CreatedBy, maxName)
}

// Snapshot asks GET /v1/snapshot: what the client manages, read at once.
// The client needs the scopes and hosts permissions.
func (c *Client) Snapshot(ctx context.Context) (*Snapshot, error) {
	var ans snapshotAnswer
	if err := c.Do(ctx, http.MethodGet, "/v1/snapshot", nil, &ans); err != nil {
		return nil, err
	}
	snap, err := ans.check()
	if err != nil {
		return nil, &BadAnswerError{URL: c.base, Err: err}
	}
	return snap, nil
}

// HostSpec is one host client of a snapshot plan: a name under the
// client's host prefix and the networks it may connect from.
type HostSpec struct {
	Name string   `json:"name"`
	From []string `json:"from"`
}

// SnapshotPlan is the whole desired set the client writes with PUT
// /v1/snapshot: Scopes replaces the scopes under its scope prefix and
// Hosts the host clients it created under its host prefix, at
// Precondition. Both must be non-nil; empty ones empty the set. PlanHash
// is 64 lowercase hex digits that name the plan.
type SnapshotPlan struct {
	Precondition
	Scopes   map[string]json.RawMessage `json:"scopes"`
	Hosts    []HostSpec                 `json:"hosts"`
	PlanHash string                     `json:"plan_hash"`
}

// CreatedHost is a host client a plan created and its proxy secret, which
// the server shows once. Its String and GoString name the host only.
type CreatedHost struct {
	Name        string `json:"name"`
	ProxySecret string `json:"proxy_secret"`
}

// String names the host and no secret.
func (h CreatedHost) String() string { return "created host " + h.Name }

// GoString is String, for %#v.
func (h CreatedHost) GoString() string { return h.String() }

// Format prints String for every verb, so %+v shows no secret either.
func (h CreatedHost) Format(f fmt.State, _ rune) { fmt.Fprint(f, h.String()) }

// SnapshotResult is the answer of PUT /v1/snapshot: the generation after
// the change, the scopes with live leases kept although the plan left them
// out, and the host clients created with their proxy secrets. Warning is
// set when the change is in force but its backup or audit write failed on
// the server. Its String and GoString name hosts only.
type SnapshotResult struct {
	Generation uint64        `json:"generation"`
	Retained   []string      `json:"retained"`
	Created    []CreatedHost `json:"created"`
	Warning    string        `json:"warning,omitempty"`
}

// String lists the generation, the retained scopes and the hosts created,
// and no secret.
func (r SnapshotResult) String() string {
	names := make([]string, 0, len(r.Created))
	for _, h := range r.Created {
		names = append(names, h.Name)
	}
	sort.Strings(names)
	return fmt.Sprintf("generation %d retained %v hosts created %v", r.Generation, r.Retained, names)
}

// GoString is String, for %#v.
func (r SnapshotResult) GoString() string { return r.String() }

// Format prints String for every verb, so %+v shows no secret either.
func (r SnapshotResult) Format(f fmt.State, _ rune) { fmt.Fprint(f, r.String()) }

var planHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ApplySnapshot asks PUT /v1/snapshot with plan. A plan with nil scopes or
// hosts, or a plan hash that is not 64 lowercase hex digits, is refused
// here without a request. A lost answer is resolved by reading a new
// snapshot, and by RekeyHost for a created host whose secret was not
// kept; sending the plan again at the old generation is refused.
func (c *Client) ApplySnapshot(ctx context.Context, plan SnapshotPlan) (*SnapshotResult, error) {
	if plan.Scopes == nil || plan.Hosts == nil {
		return nil, errors.New("ApplySnapshot needs scopes and hosts; empty ones empty the set")
	}
	if !planHash.MatchString(plan.PlanHash) {
		return nil, errors.New("ApplySnapshot needs a plan hash of 64 lowercase hex digits")
	}
	var out SnapshotResult
	if err := c.Do(ctx, http.MethodPut, "/v1/snapshot", plan, &out); err != nil {
		return nil, err
	}
	if out.Retained == nil {
		out.Retained = []string{}
	}
	return &out, nil
}

// RekeyResult is the answer of a host rekey: the new proxy secret, the
// generation (unchanged, since a proxy secret is not part of a snapshot)
// and the server's warning, as in SnapshotResult. Its String and
// GoString carry no secret.
type RekeyResult struct {
	ProxySecret string `json:"proxy_secret"`
	Generation  uint64 `json:"generation"`
	Warning     string `json:"warning,omitempty"`
}

// String shows the generation and no secret.
func (r RekeyResult) String() string {
	return fmt.Sprintf("host rekeyed at generation %d", r.Generation)
}

// GoString is String, for %#v.
func (r RekeyResult) GoString() string { return r.String() }

// Format prints String for every verb, so %+v shows no secret either.
func (r RekeyResult) Format(f fmt.State, _ rune) { fmt.Fprint(f, r.String()) }

// RekeyHost asks POST /v1/hosts/{name}/rekey with pre: a new proxy secret
// for one of the host clients the caller created.
func (c *Client) RekeyHost(ctx context.Context, name string, pre Precondition) (*RekeyResult, error) {
	var out RekeyResult
	if err := c.Do(ctx, http.MethodPost, "/v1/hosts/"+url.PathEscape(name)+"/rekey", pre, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
