// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"context"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/store"
)

// SecretInfo is the public description of an assigned secret: where it
// is bound, the paths it must never reach and what kind it is, never its
// value. Profile and Meta are set for a renewable secret only, and
// Routing for one whose profile intercepts the agent's own refresh.
type SecretInfo struct {
	Name      string            `json:"name"`
	Hosts     []string          `json:"hosts"`
	Header    string            `json:"header"`
	DenyPaths []string          `json:"deny_paths,omitempty"`
	Type      string            `json:"type"`
	Profile   string            `json:"profile,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
	Routing   *SecretRouting    `json:"routing,omitempty"`
}

// SecretRouting is the public routing of a renewable secret's agent
// refresh: the mode ("stub" or "deny"), the token URL and the path on its
// host that the proxy answers in place of the provider.
type SecretRouting struct {
	AgentRefresh     string `json:"agent_refresh"`
	TokenURL         string `json:"token_url"`
	AgentRefreshPath string `json:"agent_refresh_path"`
}

// Secret types, as GET /v1/secrets names them.
const (
	TypeStatic  = "static"
	TypeRefresh = "refresh"
)

// secretAnswer is one element of GET /v1/secrets as sent. Pointers tell
// an absent member from an empty one. It is decoded strictly: a member
// it does not name, such as a value or a refresh token, fails closed.
type secretAnswer struct {
	Name      *string           `json:"name"`
	Hosts     []string          `json:"hosts"`
	Header    *string           `json:"header"`
	DenyPaths []string          `json:"deny_paths"`
	Type      *string           `json:"type"`
	Profile   string            `json:"profile"`
	Meta      map[string]string `json:"meta"`
	Routing   *routingAnswer    `json:"routing"`
}

type routingAnswer struct {
	AgentRefresh     *string `json:"agent_refresh"`
	TokenURL         *string `json:"token_url"`
	AgentRefreshPath *string `json:"agent_refresh_path"`
}

// check validates one secret and returns its typed description. The
// error never quotes a server text that could be a value.
func (a *secretAnswer) check() (SecretInfo, error) {
	if a.Name == nil || a.Hosts == nil || a.Header == nil || a.Type == nil {
		return SecretInfo{}, errors.New("the server sent a secret without name, hosts, header or type")
	}
	if !store.ValidSecretName(*a.Name) {
		return SecretInfo{}, errors.New("the server sent a secret name that is not valid")
	}
	b := policy.Binding{Hosts: a.Hosts, Header: *a.Header, DenyPaths: a.DenyPaths}
	if len(a.Hosts) > maxNames || len(a.DenyPaths) > maxNames || b.Validate() != nil {
		return SecretInfo{}, fmt.Errorf("the server sent secret %s with hosts, a header or deny paths that are not valid", *a.Name)
	}
	info := SecretInfo{
		Name: *a.Name, Hosts: slices.Clone(a.Hosts), Header: *a.Header, DenyPaths: slices.Clone(a.DenyPaths), Type: *a.Type,
	}
	switch *a.Type {
	case TypeStatic:
		if a.Profile != "" || a.Meta != nil || a.Routing != nil {
			return SecretInfo{}, fmt.Errorf("the server sent static secret %s with a profile, meta or routing", *a.Name)
		}
		return info, nil
	case TypeRefresh:
	default:
		return SecretInfo{}, fmt.Errorf("the server sent secret %s with a type that is neither %q nor %q", *a.Name, TypeStatic, TypeRefresh)
	}
	if !policy.ValidProfileName(a.Profile) || policy.CheckMeta(a.Meta) != nil {
		return SecretInfo{}, fmt.Errorf("the server sent renewable secret %s with a profile name or meta that is not valid", *a.Name)
	}
	info.Profile, info.Meta = a.Profile, maps.Clone(a.Meta)
	if a.Routing != nil {
		r, err := a.Routing.check()
		if err != nil {
			return SecretInfo{}, fmt.Errorf("the server sent renewable secret %s with routing that %w", *a.Name, err)
		}
		info.Routing = r
	}
	return info, nil
}

// check validates the routing by the server's own profile rules: the
// members are set in a profile whose other members are fixed, valid
// placeholders, and the profile must validate.
func (r *routingAnswer) check() (*SecretRouting, error) {
	if r.AgentRefresh == nil || r.TokenURL == nil || r.AgentRefreshPath == nil {
		return nil, errors.New("lacks agent_refresh, token_url or agent_refresh_path")
	}
	if *r.AgentRefresh == "" {
		return nil, errors.New("has no agent refresh mode")
	}
	pr := policy.Profile{
		TokenURL: *r.TokenURL, ClientID: "placeholder", Encoding: "json", Scheme: "Bearer", Lifetime: []string{"expires_in"},
		AgentRefresh: *r.AgentRefresh, AgentRefreshPath: *r.AgentRefreshPath,
	}
	if pr.Validate() != nil {
		return nil, errors.New("is not valid")
	}
	return &SecretRouting{AgentRefresh: *r.AgentRefresh, TokenURL: *r.TokenURL, AgentRefreshPath: *r.AgentRefreshPath}, nil
}

// Secrets asks GET /v1/secrets: the public metadata of the secrets
// assigned to the client, which needs the scopes permission. The answer
// is validated and fails closed with a *BadAnswerError: an element with a
// member this client does not know (a value, a refresh token, anything
// else), a missing or invalid member, a static secret with a profile, or
// a name sent twice.
func (c *Client) Secrets(ctx context.Context) ([]SecretInfo, error) {
	var raw []json.RawMessage
	if err := c.Do(ctx, http.MethodGet, "/v1/secrets", nil, &raw); err != nil {
		return nil, err
	}
	out, err := checkSecrets(raw)
	if err != nil {
		return nil, &BadAnswerError{URL: c.base, Err: err}
	}
	return out, nil
}

func checkSecrets(raw []json.RawMessage) ([]SecretInfo, error) {
	if raw == nil {
		return nil, errors.New("the server sent no secret list")
	}
	if len(raw) > maxNames {
		return nil, errors.New("the server sent too many secrets")
	}
	out := make([]SecretInfo, 0, len(raw))
	seen := map[string]bool{}
	for _, r := range raw {
		var a secretAnswer
		if err := jsonv2.Unmarshal(r, &a, jsonv2.RejectUnknownMembers(true)); err != nil {
			return nil, errors.New("the server sent a secret with a member this client does not know, or malformed")
		}
		info, err := a.check()
		if err != nil {
			return nil, err
		}
		if seen[info.Name] {
			return nil, fmt.Errorf("the server sent secret %s twice", info.Name)
		}
		seen[info.Name] = true
		out = append(out, info)
	}
	return out, nil
}

// Precondition is what a writer read in a snapshot and names again when it
// writes: the store generation and its own writer id (the fingerprint of
// its key) and epoch. A write at another generation is refused with 409
// and CodeGeneration (read again); one with another writer id or epoch, or
// before the owner reauthorized the writer after a restore or an upgrade
// of the server's store, is refused with 403 (fenced: the writer must
// stop, not retry).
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

// hostAnswer is a host as sent. A nil From is an absent or null member.
type hostAnswer struct {
	Name        string   `json:"name"`
	From        []string `json:"from"`
	CreatedBy   string   `json:"created_by"`
	ProxySecret string   `json:"proxy_secret"`
}

// check validates the answer and returns the snapshot. Absent members,
// texts a terminal would interpret, invalid names or networks, a host
// without its networks (an empty list would read as any network), a scope
// without its hash and a proxy secret fail closed; the error never carries
// a value.
func (a *snapshotAnswer) check() (*Snapshot, error) {
	if a.Generation == nil || a.WriterID == nil || a.WriterEpoch == nil || a.Scopes == nil || a.ScopeHashes == nil || a.Hosts == nil || a.ForeignHosts == nil {
		return nil, errors.New("the server sent a snapshot without generation, writer_id, writer_epoch, scopes, scope_hashes, hosts or foreign_hosts")
	}
	if err := cleanText("writer_id", *a.WriterID, maxName); err != nil {
		return nil, err
	}
	if len(a.Scopes) > maxNames || len(a.Hosts) > maxNames || len(a.ForeignHosts) > maxNames {
		return nil, errors.New("the server sent too many scopes or hosts")
	}
	for name := range a.Scopes {
		if !policy.ValidScopeName(name) {
			return nil, errors.New("the server sent a scope name that is not valid")
		}
		if !planHash.MatchString(a.ScopeHashes[name]) {
			return nil, errors.New("the server sent a scope without a hash of 64 hex digits")
		}
	}
	if len(a.ScopeHashes) != len(a.Scopes) {
		return nil, errors.New("the server sent the hash of a scope it did not send")
	}
	snap := &Snapshot{
		Precondition: Precondition{Generation: *a.Generation, WriterID: *a.WriterID, WriterEpoch: *a.WriterEpoch},
		Scopes:       a.Scopes,
		ScopeHashes:  a.ScopeHashes,
		Hosts:        make([]SnapshotHost, 0, len(a.Hosts)),
		ForeignHosts: make([]ForeignHost, 0, len(a.ForeignHosts)),
	}
	for _, h := range a.Hosts {
		if err := h.check(); err != nil {
			return nil, err
		}
		if h.From == nil {
			return nil, errors.New("the server sent a host without its networks")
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
// client's host prefix and the networks it may connect from. From must not
// be nil; an empty one means any network.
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

// LogValue is String, so a slog handler, the JSON one included, shows no
// secret. slog does not ask the elements of a slice or the fields of a
// struct: log a CreatedHost or a SnapshotResult, not a slice of hosts.
func (h CreatedHost) LogValue() slog.Value { return slog.StringValue(h.String()) }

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

// LogValue is String, so a slog handler shows no secret (see
// CreatedHost.LogValue).
func (r SnapshotResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// applyAnswer is the body of PUT /v1/snapshot as sent. Pointers and nil
// lists tell an absent or null member from an empty one.
type applyAnswer struct {
	Generation *uint64         `json:"generation"`
	Retained   []string        `json:"retained"`
	Created    []createdAnswer `json:"created"`
	Warning    string          `json:"warning"`
}

type createdAnswer struct {
	Name        string `json:"name"`
	ProxySecret string `json:"proxy_secret"`
}

// check validates the answer to plan and returns the result: the members
// must be there, the generation not older than the plan's, every retained
// name a scope name, and every created host one of the plan, named once
// and with a proxy secret. The warning is cleaned, not refused, since it
// comes with secrets in force. The error never carries a value.
func (a *applyAnswer) check(plan SnapshotPlan) (*SnapshotResult, error) {
	if a.Generation == nil || a.Retained == nil || a.Created == nil {
		return nil, errors.New("the server answered a snapshot write without generation, retained or created")
	}
	if *a.Generation < plan.Generation {
		return nil, fmt.Errorf("the server answered generation %d to a write at generation %d", *a.Generation, plan.Generation)
	}
	for _, name := range a.Retained {
		if !policy.ValidScopeName(name) {
			return nil, errors.New("the server sent a retained name that is not a scope name")
		}
	}
	asked := make(map[string]bool, len(plan.Hosts))
	for _, h := range plan.Hosts {
		asked[h.Name] = true
	}
	res := &SnapshotResult{
		Generation: *a.Generation, Retained: a.Retained, Created: make([]CreatedHost, 0, len(a.Created)),
		Warning: printable(a.Warning, maxMessage),
	}
	for _, h := range a.Created {
		if !asked[h.Name] {
			return nil, fmt.Errorf("the server created the host %q, which is not in the plan or is named twice", printable(h.Name, 80))
		}
		delete(asked, h.Name)
		if !validProxySecret(h.ProxySecret) {
			return nil, fmt.Errorf("the server sent no valid proxy secret for the created host %q", printable(h.Name, 80))
		}
		res.Created = append(res.Created, CreatedHost{Name: h.Name, ProxySecret: h.ProxySecret})
	}
	return res, nil
}

// validProxySecret reports whether s has the form of the proxy secrets
// the server makes: 32 bytes in base64url without padding, 43 characters.
func validProxySecret(s string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 32 && len(s) == 43
}

var planHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ApplySnapshot asks PUT /v1/snapshot with plan. A plan with nil scopes or
// hosts, a host with nil networks, or a plan hash that is not 64 lowercase
// hex digits, is refused here without a request. A 409 says why in
// APIError.Code. An answer that is incomplete or does not fit the plan is
// a *BadAnswerError: the change may be in force. Such an answer, like a
// lost one, is resolved by reading a new snapshot, and by RekeyHost for a
// created host whose secret was not kept; sending the plan again at the
// old generation is refused.
func (c *Client) ApplySnapshot(ctx context.Context, plan SnapshotPlan) (*SnapshotResult, error) {
	if plan.Scopes == nil || plan.Hosts == nil {
		return nil, errors.New("ApplySnapshot needs scopes and hosts; empty ones empty the set")
	}
	if !planHash.MatchString(plan.PlanHash) {
		return nil, errors.New("ApplySnapshot needs a plan hash of 64 lowercase hex digits")
	}
	for _, h := range plan.Hosts {
		if h.From == nil {
			return nil, fmt.Errorf("ApplySnapshot needs the networks of host %q; an empty list means any network", h.Name)
		}
	}
	var ans applyAnswer
	if err := c.Do(ctx, http.MethodPut, "/v1/snapshot", plan, &ans); err != nil {
		return nil, err
	}
	res, err := ans.check(plan)
	if err != nil {
		return nil, &BadAnswerError{URL: c.base, Err: err}
	}
	return res, nil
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

// LogValue is String, so a slog handler shows no secret (see
// CreatedHost.LogValue).
func (r RekeyResult) LogValue() slog.Value { return slog.StringValue(r.String()) }

// rekeyAnswer is the body of a host rekey as sent.
type rekeyAnswer struct {
	ProxySecret string  `json:"proxy_secret"`
	Generation  *uint64 `json:"generation"`
	Warning     string  `json:"warning"`
}

// check validates the answer to a rekey at pre, as applyAnswer.check does:
// it must carry a proxy secret and the generation of pre, which a rekey
// keeps.
func (a *rekeyAnswer) check(pre Precondition) (*RekeyResult, error) {
	if !validProxySecret(a.ProxySecret) {
		return nil, errors.New("the server answered a rekey without a valid proxy secret")
	}
	if a.Generation == nil || *a.Generation != pre.Generation {
		return nil, errors.New("the server answered a rekey without its generation or with another one")
	}
	return &RekeyResult{ProxySecret: a.ProxySecret, Generation: *a.Generation, Warning: printable(a.Warning, maxMessage)}, nil
}

// RekeyHost asks POST /v1/hosts/{name}/rekey with pre: a new proxy secret
// for one of the host clients the caller created. An answer without a
// valid secret or at another generation is a *BadAnswerError: the old
// secret may be gone, so rekey again.
func (c *Client) RekeyHost(ctx context.Context, name string, pre Precondition) (*RekeyResult, error) {
	var ans rekeyAnswer
	if err := c.Do(ctx, http.MethodPost, "/v1/hosts/"+url.PathEscape(name)+"/rekey", pre, &ans); err != nil {
		return nil, err
	}
	res, err := ans.check(pre)
	if err != nil {
		return nil, &BadAnswerError{URL: c.base, Err: err}
	}
	return res, nil
}
