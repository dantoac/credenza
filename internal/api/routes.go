// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/sign"
)

// networkRoutes are the routes of the network API. None of them is under
// /v1/admin/.
func (s *Server) networkRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.enrollKey)
	mux.Handle("GET /v1/self", s.signed(s.self))
	mux.Handle("GET /v1/ca", s.signed(s.ca))
	mux.Handle("GET /v1/ca/metadata", s.signed(s.caMetadata))
	mux.Handle("POST /v1/leases", s.signed(s.mint))
	mux.Handle("GET /v1/leases", s.signed(s.leases))
	mux.Handle("POST /v1/leases/{id}/renew", s.signed(s.renew))
	mux.Handle("DELETE /v1/leases/{id}", s.signed(s.revoke))
	mux.Handle("GET /v1/secrets", s.signed(s.secrets))
	mux.Handle("GET /v1/snapshot", s.signed(s.snapshot))
	mux.Handle("PUT /v1/snapshot", s.signed(s.applySnapshot))
	mux.Handle("POST /v1/hosts/{name}/rekey", s.signed(s.rekeyHost))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An unauthenticated connection past its lifetime ends after this
		// response.
		if tc, ok := r.Context().Value(connKey{}).(*trackedConn); ok && s.conns.expired(tc) {
			w.Header().Set("Connection", "close")
		}
		mux.ServeHTTP(w, r)
	})
}

// adminRoutes are the routes of the admin socket, all under /v1/admin/;
// every request acts as the owner.
func (s *Server) adminRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("PUT /v1/admin/secrets/{name}", admin(s.secretSet))
	mux.Handle("DELETE /v1/admin/secrets/{name}", admin(s.secretRemove))
	mux.Handle("GET /v1/admin/secrets", admin(s.secretList))
	mux.Handle("GET /v1/admin/secrets/status", admin(s.secretStatus))
	mux.Handle("PUT /v1/admin/profiles/{name}", admin(s.profilePut))
	mux.Handle("DELETE /v1/admin/profiles/{name}", admin(s.profileRemove))
	mux.Handle("GET /v1/admin/profiles", admin(s.profileList))
	mux.Handle("PUT /v1/admin/scopes/{name...}", admin(s.scopePut))
	mux.Handle("DELETE /v1/admin/scopes/{name...}", admin(s.scopeRemove))
	mux.Handle("GET /v1/admin/scopes", admin(s.scopeList))
	mux.Handle("GET /v1/admin/clients", admin(s.clientList))
	mux.Handle("GET /v1/admin/clients/pending", admin(s.pending))
	mux.Handle("POST /v1/admin/clients/{name}/approve", admin(s.clientApprove))
	mux.Handle("PUT /v1/admin/clients/{name}", admin(s.clientSet))
	mux.Handle("DELETE /v1/admin/clients/{name}", admin(s.clientRemove))
	mux.Handle("POST /v1/admin/clients/{name}/rekey", admin(s.clientRekey))
	mux.Handle("POST /v1/admin/ca/domains", admin(s.addDomain))
	mux.Handle("GET /v1/admin/ca", admin(s.adminCA))
	mux.Handle("GET /v1/admin/server", admin(s.adminServer))
	mux.Handle("DELETE /v1/admin/leases/{id}", admin(s.leaseRevoke))
	mux.Handle("DELETE /v1/admin/leases", admin(s.leaseRevokeScope))
	mux.Handle("GET /v1/admin/leases", admin(s.leaseList))
	return mux
}

// adminHandler serves an owner request with its body; a returned error
// is answered by adminFail.
type adminHandler func(w http.ResponseWriter, r *http.Request, body []byte) error

func admin(h adminHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := readBody(w, r)
		if err == nil {
			err = h(w, r, body)
		}
		if err != nil && !writeConflict(w, err) {
			adminFail(w, err)
		}
	})
}

// writeConflict answers err as 409 with its stable code, {"error", "code"},
// and reports whether err has one (service.ConflictCode).
func writeConflict(w http.ResponseWriter, err error) bool {
	code := service.ConflictCode(err)
	if code == "" {
		return false
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	writeJSON(w, http.StatusConflict, map[string]string{"error": "credenza: " + msg, "code": code})
	return true
}

// Network handlers.

func (s *Server) enrollKey(w http.ResponseWriter, r *http.Request) {
	addr, ok := remoteIP(r.RemoteAddr)
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown remote address")
		return
	}
	if !s.enroll.allow(addr, s.now()) {
		writeError(w, http.StatusTooManyRequests, "too many enrollments from this address, retry later")
		return
	}
	body, err := readBody(w, r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := decode(body, &req); err != nil {
		s.fail(w, err)
		return
	}
	pub, err := base64.StdEncoding.DecodeString(req.Key)
	if err != nil {
		s.fail(w, fmt.Errorf("%w: key is not base64", service.ErrUsage))
		return
	}
	if _, err := s.svc.Enroll(ed25519.PublicKey(pub), addr); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"server": s.fp})
}

// self answers the client's own record as a public projection: name,
// permissions, what the owner assigned (default scope, the scopes it may
// mint, scope and host prefixes, the secrets its scopes may name, the
// networks it may connect from, direct, connection limit), the renew
// limit of serve in whole seconds and where the proxy is. Secret names
// are public; no value is. proxy_secret goes only here, only to an
// approved client that holds the proxy permission, over the signed
// channel, and is never logged.
func (s *Server) self(w http.ResponseWriter, _ *http.Request, p service.Principal, c client.Client, _ []byte) {
	perms := make([]client.Perm, 0, len(c.Perms))
	perms = append(perms, c.Perms...)
	out := map[string]any{
		"name":          p.Name,
		"perms":         perms,
		"default_scope": c.DefaultScope,
		"proxy_port":    s.cfg.ProxyPort,
		"unlock_hint":   s.cfg.UnlockHint,
		"scope_prefix":  c.ScopePrefix,
		"scope_secrets": nonNil(c.ScopeSecrets),
		"host_prefix":   c.HostPrefix,
		"mint":          nonNil(c.Mint),
		"from":          nonNil(c.From),
		"direct":        c.Direct,
		"max_conns":     c.MaxConns,
		"max_session":   int64(s.svc.SessionLimit() / time.Second),
	}
	if s.cfg.ProxyName != "" {
		out["proxy_name"] = s.cfg.ProxyName
	}
	if c.Has(client.Proxy) {
		out["proxy_secret"] = c.ProxySecret
	}
	writeJSON(w, http.StatusOK, out)
}

// ca answers the credenza CA, which signs the intercepted hosts, then
// the proxy CA, which signs the proxy listener.
func (s *Server) ca(w http.ResponseWriter, _ *http.Request, _ service.Principal, _ client.Client, _ []byte) {
	writePEM(w, append(s.svc.CA.CertPEM(), s.cfg.ProxyCA...))
}

// caMetadata answers the same two CAs as ca, each under its own label,
// with the proxy name and their generation (service.CAGeneration). A CA
// or a proxy name that does not pass service.CAMetadataOf is an internal
// error: no metadata is better than metadata a client cannot trust.
func (s *Server) caMetadata(w http.ResponseWriter, _ *http.Request, _ service.Principal, _ client.Client, _ []byte) {
	m, err := service.CAMetadataOf(s.svc.CA.CertPEM(), s.cfg.ProxyCA, s.cfg.ProxyName)
	if err != nil {
		s.fail(w, fmt.Errorf("CA metadata: %w", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"generation":      m.Generation,
		"proxy_name":      m.ProxyName,
		"interception_ca": m.InterceptionCA,
		"proxy_ca":        m.ProxyCA,
	})
}

func writePEM(w http.ResponseWriter, pem []byte) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(pem)
}

// issuedJSON is a minted token with the public description of its
// secret: type, and profile and meta for a renewable one. Never a value.
type issuedJSON struct {
	Env     string            `json:"env"`
	Token   string            `json:"token"`
	Type    string            `json:"type"`
	Profile string            `json:"profile,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
}

func (s *Server) mint(w http.ResponseWriter, _ *http.Request, p service.Principal, _ client.Client, body []byte) {
	var req struct {
		Scope       string   `json:"scope"`
		Envs        []string `json:"envs"`
		Presenters  []string `json:"presenters"`
		OperationID string   `json:"operation_id"`
	}
	if err := decode(body, &req); err != nil {
		s.fail(w, err)
		return
	}
	res, err := s.svc.Mint(p, service.MintRequest{
		Scope: req.Scope, Envs: req.Envs, Presenters: req.Presenters, OperationID: req.OperationID,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	tokens := make([]issuedJSON, 0, len(res.Tokens))
	for _, t := range res.Tokens {
		m := res.Secrets[t.Env]
		tokens = append(tokens, issuedJSON{Env: t.Env, Token: t.Token, Type: m.Type, Profile: m.Profile, Meta: m.Meta})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lease":       res.Lease,
		"expires":     res.Expires.UTC(),
		"tokens":      tokens,
		"unset":       nonNil(res.Unset),
		"local_login": nonNil(res.LocalLogin),
	})
}

func (s *Server) leases(w http.ResponseWriter, _ *http.Request, p service.Principal, _ client.Client, _ []byte) {
	// operation_id is absent for a lease minted without one.
	type leaseJSON struct {
		Lease       string    `json:"lease"`
		Scope       string    `json:"scope"`
		Presenters  []string  `json:"presenters"`
		Expires     time.Time `json:"expires"`
		OperationID string    `json:"operation_id,omitempty"`
		CreatedAt   time.Time `json:"created_at"`
	}
	out := []leaseJSON{}
	for _, l := range s.svc.Leases(p) {
		out = append(out, leaseJSON{
			Lease: l.Lease, Scope: l.Scope, Presenters: nonNil(l.Presenters), Expires: l.Expires.UTC(),
			OperationID: l.OperationID, CreatedAt: l.Created.UTC(),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request, p service.Principal, _ client.Client, _ []byte) {
	exp, err := s.svc.Renew(p, r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"expires": exp.UTC()})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, p service.Principal, _ client.Client, _ []byte) {
	if err := s.svc.Revoke(p, r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type secretJSON struct {
	Name      string            `json:"name"`
	Hosts     []string          `json:"hosts"`
	Header    string            `json:"header"`
	DenyPaths []string          `json:"deny_paths"`
	Type      string            `json:"type"`
	Profile   string            `json:"profile,omitempty"`
	Meta      map[string]string `json:"meta,omitempty"`
	Routing   *routingJSON      `json:"routing,omitempty"`
}

type routingJSON struct {
	AgentRefresh     string `json:"agent_refresh"`
	TokenURL         string `json:"token_url"`
	AgentRefreshPath string `json:"agent_refresh_path"`
}

// secretsJSON lists secrets by name, hosts, header, deny paths, type,
// profile, meta and the routing of an agent refresh: there is no field
// for a value, a refresh token or a profile's client id or extra members.
func secretsJSON(infos []service.SecretInfo) []secretJSON {
	out := make([]secretJSON, 0, len(infos))
	for _, i := range infos {
		j := secretJSON{
			Name: i.Name, Hosts: nonNil(i.Hosts), Header: i.Header, DenyPaths: nonNil(i.DenyPaths),
			Type: i.Type, Profile: i.Profile, Meta: i.Meta,
		}
		if r := i.Routing; r != nil {
			j.Routing = &routingJSON{AgentRefresh: r.AgentRefresh, TokenURL: r.TokenURL, AgentRefreshPath: r.AgentRefreshPath}
		}
		out = append(out, j)
	}
	return out
}

func (s *Server) secrets(w http.ResponseWriter, _ *http.Request, p service.Principal, c client.Client, _ []byte) {
	if !c.Has(client.Scopes) {
		s.fail(w, fmt.Errorf("%w: client %q lacks the scopes permission", service.ErrForbidden, p.Name))
		return
	}
	writeJSON(w, http.StatusOK, secretsJSON(s.svc.SecretInfos(p)))
}

// savedWarning is the warning of a change that is in force although the
// directory sync, the backup or an audit write after the save failed; the
// detail goes to the error log.
const savedWarning = "saved, but the directory sync, backup or audit write after it failed on the server"

// preconditionJSON is service.Precondition on the wire. Every member is
// required: a pointer left nil is a missing member.
type preconditionJSON struct {
	Generation  *uint64 `json:"generation"`
	WriterID    *string `json:"writer_id"`
	WriterEpoch *uint64 `json:"writer_epoch"`
}

func (j preconditionJSON) precondition() (service.Precondition, error) {
	if j.Generation == nil || j.WriterID == nil || j.WriterEpoch == nil {
		return service.Precondition{}, fmt.Errorf(`%w: request body needs "generation", "writer_id" and "writer_epoch"`, service.ErrUsage)
	}
	return service.Precondition{Generation: *j.Generation, WriterID: *j.WriterID, WriterEpoch: *j.WriterEpoch}, nil
}

// signedBy returns p with the key that signed the request, which is the
// one of c (see signed). The service fences a write whose writer_id is
// another key, with a deny in the audit log.
func signedBy(p service.Principal, c client.Client) service.Principal {
	if pub, err := c.PublicKey(); err == nil {
		p.SignedBy = sign.Fingerprint(pub)
	}
	return p
}

type snapshotHostJSON struct {
	Name      string         `json:"name"`
	From      []netip.Prefix `json:"from"`
	CreatedBy string         `json:"created_by"`
}

type foreignHostJSON struct {
	Name      string `json:"name"`
	CreatedBy string `json:"created_by"`
}

// snapshot answers what the client manages, from one read of the store:
// generation, writer id and epoch, the scopes under its scope prefix with
// their hashes, its hosts as name, from and created_by, and the other
// clients under its host prefix as name and created_by. No member carries
// a secret value or a proxy secret.
func (s *Server) snapshot(w http.ResponseWriter, _ *http.Request, p service.Principal, _ client.Client, _ []byte) {
	snap, err := s.svc.Snapshot(p)
	if err != nil {
		s.fail(w, err)
		return
	}
	hosts := make([]snapshotHostJSON, 0, len(snap.Hosts))
	for _, h := range snap.Hosts {
		hosts = append(hosts, snapshotHostJSON{Name: h.Name, From: nonNil(h.From), CreatedBy: h.CreatedBy})
	}
	foreign := make([]foreignHostJSON, 0, len(snap.ForeignHosts))
	for _, h := range snap.ForeignHosts {
		foreign = append(foreign, foreignHostJSON{Name: h.Name, CreatedBy: h.CreatedBy})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generation":    snap.Generation,
		"writer_id":     snap.WriterID,
		"writer_epoch":  snap.WriterEpoch,
		"scopes":        snap.Scopes,
		"scope_hashes":  snap.ScopeHashes,
		"hosts":         hosts,
		"foreign_hosts": foreign,
	})
}

// parseScopes decodes each raw scope strictly (policy.ParseScope).
func parseScopes(raw map[string]json.RawMessage) (map[string]policy.Scope, error) {
	out := make(map[string]policy.Scope, len(raw))
	for name, b := range raw {
		sc, err := policy.ParseScope(b)
		if err != nil {
			return nil, fmt.Errorf("%w: scope %q: %v", service.ErrUsage, name, err)
		}
		out[name] = sc
	}
	return out, nil
}

type createdJSON struct {
	Name        string `json:"name"`
	ProxySecret string `json:"proxy_secret"`
}

// applySnapshot takes the whole desired set of the client with its
// precondition and plan hash. The desired set replaces both prefixes, so
// a missing "scopes" or "hosts" member is refused rather than read as
// "delete everything"; empty ones empty the set. A host without "from",
// or with null, is refused too rather than opened to any network, which
// is []. A change that is saved although a later step failed (savedWarning)
// is answered 200 with a warning, because the proxy secrets of the created
// hosts are in force and are not shown again.
func (s *Server) applySnapshot(w http.ResponseWriter, _ *http.Request, p service.Principal, c client.Client, body []byte) {
	var req struct {
		preconditionJSON
		Scopes map[string]json.RawMessage `json:"scopes"`
		Hosts  []struct {
			Name string         `json:"name"`
			From []netip.Prefix `json:"from"`
		} `json:"hosts"`
		PlanHash *string `json:"plan_hash"`
	}
	if err := decodeRequired(body, &req); err != nil {
		s.fail(w, err)
		return
	}
	pre, err := req.precondition()
	if err == nil && (req.Scopes == nil || req.Hosts == nil || req.PlanHash == nil) {
		err = fmt.Errorf(`%w: request body needs "scopes", "hosts" and "plan_hash"`, service.ErrUsage)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	scopes, err := parseScopes(req.Scopes)
	if err != nil {
		s.fail(w, err)
		return
	}
	hosts := make([]service.HostSpec, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h.From == nil {
			s.fail(w, fmt.Errorf(`%w: host %q needs "from"; [] means any network`, service.ErrUsage, h.Name))
			return
		}
		hosts = append(hosts, service.HostSpec{Name: h.Name, From: h.From})
	}
	res, err := s.svc.ApplySnapshot(signedBy(p, c), service.SnapshotRequest{Precondition: pre, Scopes: scopes, Hosts: hosts, PlanHash: *req.PlanHash})
	if err != nil && !res.Committed {
		if !writeConflict(w, err) {
			s.fail(w, err)
		}
		return
	}
	created := make([]createdJSON, 0, len(res.Created))
	for _, h := range res.Created {
		created = append(created, createdJSON{Name: h.Name, ProxySecret: h.ProxySecret})
	}
	out := map[string]any{"generation": res.Generation, "retained": nonNil(res.Retained), "created": created}
	if err != nil {
		s.logf("%v", err)
		out["warning"] = savedWarning
	}
	writeJSON(w, http.StatusOK, out)
}

// rekeyHost takes the precondition of a snapshot write; the generation
// answered is the same, since a proxy secret is not part of a snapshot.
func (s *Server) rekeyHost(w http.ResponseWriter, r *http.Request, p service.Principal, c client.Client, body []byte) {
	var req preconditionJSON
	if err := decodeRequired(body, &req); err != nil {
		s.fail(w, err)
		return
	}
	pre, err := req.precondition()
	if err != nil {
		s.fail(w, err)
		return
	}
	secret, err := s.svc.RekeyHost(signedBy(p, c), r.PathValue("name"), pre)
	if err != nil && secret == "" {
		if !writeConflict(w, err) {
			s.fail(w, err)
		}
		return
	}
	out := map[string]any{"proxy_secret": secret, "generation": pre.Generation}
	if err != nil {
		s.logf("%v", err)
		out["warning"] = savedWarning
	}
	writeJSON(w, http.StatusOK, out)
}

// Admin handlers.

func (s *Server) secretSet(w http.ResponseWriter, r *http.Request, body []byte) error {
	var req struct {
		Type         string            `json:"type"`
		Value        string            `json:"value"`
		RefreshToken string            `json:"refresh_token"`
		Profile      string            `json:"profile"`
		Meta         map[string]string `json:"meta"`
		Hosts        []string          `json:"hosts"`
		Header       string            `json:"header"`
		DenyPaths    []string          `json:"deny_paths"`
		Replace      bool              `json:"replace"`
	}
	if err := decode(body, &req); err != nil {
		return err
	}
	in := service.SecretInput{
		Type: req.Type, Value: req.Value, RefreshToken: req.RefreshToken, Profile: req.Profile, Meta: req.Meta,
		Binding: policy.Binding{Hosts: req.Hosts, Header: req.Header, DenyPaths: req.DenyPaths},
	}
	if err := s.svc.SecretSet(service.OwnerPrincipal, r.PathValue("name"), in, req.Replace); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) secretRemove(w http.ResponseWriter, r *http.Request, _ []byte) error {
	if err := s.svc.SecretRemove(service.OwnerPrincipal, r.PathValue("name")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) secretList(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	writeJSON(w, http.StatusOK, secretsJSON(s.svc.SecretList(service.OwnerPrincipal)))
	return nil
}

// secretStatus lists the renewer state of every renewable secret, without
// values; a time the renewer does not know is left out.
func (s *Server) secretStatus(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	type stateJSON struct {
		Name        string    `json:"name"`
		Profile     string    `json:"profile"`
		State       string    `json:"state"`
		Expires     time.Time `json:"expires,omitzero"`
		LastRefresh time.Time `json:"last_refresh,omitzero"`
		LastError   string    `json:"last_error,omitempty"`
	}
	out := []stateJSON{}
	for _, st := range s.svc.SecretStatus(service.OwnerPrincipal) {
		out = append(out, stateJSON{
			Name: st.Name, Profile: st.Profile, State: st.State,
			Expires: st.Expires.UTC(), LastRefresh: st.LastRefresh.UTC(), LastError: st.LastError,
		})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// profilePut takes {"profile":{...},"replace":bool}; the profile is
// decoded strictly (policy.ParseProfile).
func (s *Server) profilePut(w http.ResponseWriter, r *http.Request, body []byte) error {
	name := r.PathValue("name")
	var req struct {
		Profile json.RawMessage `json:"profile"`
		Replace bool            `json:"replace"`
	}
	if err := decodeRequired(body, &req); err != nil {
		return err
	}
	if len(req.Profile) == 0 || bytes.Equal(req.Profile, []byte("null")) {
		return fmt.Errorf(`%w: request body needs a "profile" object`, service.ErrUsage)
	}
	pr, err := policy.ParseProfile(req.Profile)
	if err != nil {
		return fmt.Errorf("%w: profile %q: %v", service.ErrUsage, name, err)
	}
	if err := s.svc.ProfilePut(service.OwnerPrincipal, name, pr, req.Replace); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) profileRemove(w http.ResponseWriter, r *http.Request, _ []byte) error {
	if err := s.svc.ProfileRemove(service.OwnerPrincipal, r.PathValue("name")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) profileList(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	type profileJSON struct {
		Name    string         `json:"name"`
		Builtin bool           `json:"builtin"`
		Profile policy.Profile `json:"profile"`
	}
	out := []profileJSON{}
	for _, p := range s.svc.ProfileList(service.OwnerPrincipal) {
		out = append(out, profileJSON{Name: p.Name, Builtin: p.Builtin, Profile: p.Profile.Redacted()})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

// breakGlass reads the query parameter break_glass: absent is false, "1"
// is true, anything else is ErrUsage.
func breakGlass(r *http.Request) (bool, error) {
	q := r.URL.Query()
	if !q.Has("break_glass") {
		return false, nil
	}
	if v := q["break_glass"]; len(v) == 1 && v[0] == "1" {
		return true, nil
	}
	return false, fmt.Errorf(`%w: break_glass must be "1"`, service.ErrUsage)
}

// scopePut stores the scope in the body. With ?break_glass=1 it may
// change a scope under a client's scope prefix (see
// service.Service.ScopePutBreakGlass).
func (s *Server) scopePut(w http.ResponseWriter, r *http.Request, body []byte) error {
	name := r.PathValue("name")
	bg, err := breakGlass(r)
	if err != nil {
		return err
	}
	sc, err := policy.ParseScope(body)
	if err != nil {
		return fmt.Errorf("%w: scope %q: %v", service.ErrUsage, name, err)
	}
	put := s.svc.ScopePut
	if bg {
		put = s.svc.ScopePutBreakGlass
	}
	if err := put(service.OwnerPrincipal, name, sc); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// scopeRemove removes the scope; ?break_glass=1 as for scopePut.
func (s *Server) scopeRemove(w http.ResponseWriter, r *http.Request, _ []byte) error {
	bg, err := breakGlass(r)
	if err != nil {
		return err
	}
	remove := s.svc.ScopeRemove
	if bg {
		remove = s.svc.ScopeRemoveBreakGlass
	}
	if err := remove(service.OwnerPrincipal, r.PathValue("name")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) scopeList(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	writeJSON(w, http.StatusOK, s.svc.ScopeList(service.OwnerPrincipal))
	return nil
}

// specJSON is a client.Spec on the wire.
type specJSON struct {
	Perms        []client.Perm  `json:"perms"`
	From         []netip.Prefix `json:"from"`
	Mint         []string       `json:"mint"`
	DefaultScope string         `json:"default_scope"`
	Accept       []string       `json:"accept"`
	ScopePrefix  string         `json:"scope_prefix"`
	ScopeSecrets []string       `json:"scope_secrets"`
	HostPrefix   string         `json:"host_prefix"`
	Direct       bool           `json:"direct"`
	MaxConns     int            `json:"max_conns"`
}

func (j specJSON) spec() client.Spec {
	return client.Spec{
		Perms: j.Perms, From: j.From, Mint: j.Mint, DefaultScope: j.DefaultScope, Accept: j.Accept,
		ScopePrefix: j.ScopePrefix, ScopeSecrets: j.ScopeSecrets, HostPrefix: j.HostPrefix,
		Direct: j.Direct, MaxConns: j.MaxConns,
	}
}

// clientJSON is a client record on the wire, without its proxy secret.
type clientJSON struct {
	Key       string `json:"key"`
	CreatedBy string `json:"created_by"`
	specJSON
}

func (s *Server) clientList(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	out := map[string]clientJSON{}
	for name, c := range s.svc.ClientList(service.OwnerPrincipal) {
		out[name] = clientJSON{Key: c.Key, CreatedBy: c.CreatedBy, specJSON: specJSON{
			Perms: nonNil(c.Perms), From: nonNil(c.From), Mint: nonNil(c.Mint), DefaultScope: c.DefaultScope,
			Accept: nonNil(c.Accept), ScopePrefix: c.ScopePrefix, ScopeSecrets: nonNil(c.ScopeSecrets),
			HostPrefix: c.HostPrefix, Direct: c.Direct, MaxConns: c.MaxConns,
		}}
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) pending(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	type pendingJSON struct {
		Fingerprint string    `json:"fingerprint"`
		Addr        string    `json:"addr"`
		Since       time.Time `json:"since"`
	}
	out := []pendingJSON{}
	for _, p := range s.svc.Pending() {
		out = append(out, pendingJSON{Fingerprint: p.Fingerprint, Addr: p.Addr.String(), Since: p.Since.UTC()})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) clientApprove(w http.ResponseWriter, r *http.Request, body []byte) error {
	var req struct {
		Fingerprint string `json:"fingerprint"`
		specJSON
	}
	if err := decodeRequired(body, &req); err != nil {
		return err
	}
	if err := s.svc.ClientApprove(service.OwnerPrincipal, r.PathValue("name"), req.Fingerprint, req.spec()); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) clientSet(w http.ResponseWriter, r *http.Request, body []byte) error {
	var req specJSON
	if err := decodeRequired(body, &req); err != nil {
		return err
	}
	if err := s.svc.ClientSet(service.OwnerPrincipal, r.PathValue("name"), req.spec()); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) clientRemove(w http.ResponseWriter, r *http.Request, _ []byte) error {
	if err := s.svc.ClientRemove(service.OwnerPrincipal, r.PathValue("name")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) clientRekey(w http.ResponseWriter, r *http.Request, body []byte) error {
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(body, &req); err != nil {
		return err
	}
	if err := s.svc.ClientRekey(service.OwnerPrincipal, r.PathValue("name"), req.Fingerprint); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) addDomain(w http.ResponseWriter, _ *http.Request, body []byte) error {
	var req struct {
		Domain string `json:"domain"`
	}
	if err := decode(body, &req); err != nil {
		return err
	}
	if err := s.svc.AddDomain(service.OwnerPrincipal, req.Domain); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) adminCA(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	writePEM(w, s.svc.CA.CertPEM())
	return nil
}

// adminServer answers the server's own fingerprint, which the owner
// compares with the one a client saw at enrollment.
func (s *Server) adminServer(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	writeJSON(w, http.StatusOK, map[string]string{"key": s.fp})
	return nil
}

// nonNil returns s, or an empty slice for nil, so JSON shows [] not null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// leaseRevoke revokes the live lease {id} of any client and answers
// {"revoked": [{"lease", "scope", "client"}]}; an unknown or ended lease
// is 404.
func (s *Server) leaseRevoke(w http.ResponseWriter, r *http.Request, _ []byte) error {
	ref, err := s.svc.OwnerRevoke(service.OwnerPrincipal, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": []service.LeaseRef{ref}})
	return nil
}

// leaseRevokeScope retires the scope named by the one ?scope= value,
// then revokes every live lease of it, and answers {"retired": <bool>,
// "revoked": [...]}, the leases as leaseRevoke answers them; none is an
// empty list. retired is false for a scope that does not exist.
func (s *Server) leaseRevokeScope(w http.ResponseWriter, r *http.Request, _ []byte) error {
	v := r.URL.Query()["scope"]
	if len(v) != 1 {
		return fmt.Errorf("%w: want one scope parameter", service.ErrUsage)
	}
	res, err := s.svc.OwnerRevokeScope(service.OwnerPrincipal, v[0])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"retired": res.Retired, "revoked": nonNil(res.Revoked)})
	return nil
}

// leaseList answers every live lease of every client as [{"lease",
// "client", "scope", "operation_id", "created_at", "expires"}], never a
// token; operation_id is absent for a lease minted without one.
func (s *Server) leaseList(w http.ResponseWriter, _ *http.Request, _ []byte) error {
	type leaseJSON struct {
		Lease       string    `json:"lease"`
		Client      string    `json:"client"`
		Scope       string    `json:"scope"`
		OperationID string    `json:"operation_id,omitempty"`
		CreatedAt   time.Time `json:"created_at"`
		Expires     time.Time `json:"expires"`
	}
	all, err := s.svc.OwnerLeases(service.OwnerPrincipal)
	if err != nil {
		return err
	}
	out := []leaseJSON{}
	for _, l := range all {
		out = append(out, leaseJSON{
			Lease: l.Lease, Client: l.Client, Scope: l.Scope, OperationID: l.OperationID,
			CreatedAt: l.Created.UTC(), Expires: l.Expires.UTC(),
		})
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}
