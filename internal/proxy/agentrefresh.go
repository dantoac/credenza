// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json/v2"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/token"
)

// maxAgentRefreshBody is the largest agent refresh body read; a longer
// one is refused.
const maxAgentRefreshBody = 16 << 10

// Reasons of the agent refresh interception.
const (
	reasonAgentRefresh = "agent-refresh" // an agent refresh answered by the proxy, allowed or denied
	reasonRefreshHost  = "refresh-host"  // any other request on a host intercepted for agent refresh
)

// refreshProfiles returns the profiles, with an agent refresh rule on
// host, of the secrets of the live tokens presenter may present.
func (h *Handler) refreshProfiles(presenter, host string) []policy.Profile {
	if h.cfg.Profile == nil {
		return nil
	}
	var out []policy.Profile
	for _, name := range h.cfg.Tokens.SecretsFor(presenter) {
		p, ok := h.cfg.Profile(name)
		if ok && p.AgentRefresh != "" && p.AgentRefreshPath != "" && strings.ToLower(p.TokenHost()) == host {
			out = append(out, p)
		}
	}
	return out
}

// refreshHost reports whether host is the token host of a profile with an
// agent refresh rule, for a secret of a live token presenter may present.
// Such a host is intercepted even when no token scope allows it, so the
// agent's own refresh never reaches the real server.
//
// Interception keys on the lease's presenter list alone, through
// Registry.SecretsFor, without the client's Accept list: a lease naming a
// client as presenter makes the token host a refresh host for it even
// when it does not accept the owner. That fails closed (the stub still
// checks Accept and answers 401, other paths are 403, and a Direct client
// loses direct access to that host while the lease lives) and is
// intended: no request of a presenter reaches the real refresh server.
func (h *Handler) refreshHost(presenter, host string) bool {
	return len(h.refreshProfiles(presenter, host)) > 0
}

// agentRefresh serves r when the tunnel's host is a refresh host for its
// client and reports whether it did. A POST on the exact clean refresh
// path of one of the client's profiles is answered by serveAgentRefresh.
// Any other request is denied 403 refresh-host when no token scope allows
// the host, and also, whatever the scopes, when its clean path falls
// under a refresh path by the deny path rule (policy.DeniesPath: trailing
// slash, case and subtree), so no variant of the refresh path is
// forwarded. Nothing here is ever forwarded.
func (t *tunnel) agentRefresh(w http.ResponseWriter, r *http.Request, ev audit.Event, rec client.Client, upgrade bool) bool {
	profiles := t.h.refreshProfiles(t.client, t.host)
	if len(profiles) == 0 {
		return false
	}
	cleanPath, clean := policy.CleanRequestPath(r.URL)
	var onPath []policy.Profile
	covered := false
	for _, p := range profiles {
		if !clean {
			continue
		}
		if cleanPath == p.AgentRefreshPath {
			onPath = append(onPath, p)
		}
		if policy.DeniesPath([]string{p.AgentRefreshPath}, cleanPath) {
			covered = true
		}
	}
	if len(onPath) > 0 && r.Method == http.MethodPost && !upgrade {
		t.serveAgentRefresh(w, r, ev, rec, onPath, cleanPath)
		return true
	}
	if covered || !t.h.cfg.Tokens.HostAllowedFor(t.client, t.host) {
		t.deny(w, ev, reasonRefreshHost)
		return true
	}
	return false
}

// serveAgentRefresh answers an agent's refresh request to path, whose
// profiles are those of the client's secrets with that refresh path on
// the tunnel's host. With only deny profiles it answers 403. Otherwise it
// reads at most maxAgentRefreshBody bytes and takes refresh_token from
// them, as JSON or form as a stub profile's encoding says; the token is
// valid when it is live, the tunnel's client may present it and its
// secret has a stub profile with this host, this path and that encoding.
// A valid token is echoed as the access token, alone: no refresh_token,
// no id_token. Anything else is 401. Both denials count in the tunnel's
// deny limit. It never opens an outbound connection, and neither its
// answers nor its audit events carry body text.
func (t *tunnel) serveAgentRefresh(w http.ResponseWriter, r *http.Request, ev audit.Event, rec client.Client, profiles []policy.Profile, path string) {
	var encodings []string
	for _, p := range profiles {
		if p.AgentRefresh == "stub" && !slices.Contains(encodings, p.Encoding) {
			encodings = append(encodings, p.Encoding)
		}
	}
	if len(encodings) == 0 {
		t.deny(w, ev, reasonAgentRefresh)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAgentRefreshBody+1))
	if err != nil || len(body) > maxAgentRefreshBody {
		t.denyStatus(w, ev, reasonAgentRefresh, http.StatusUnauthorized)
		return
	}
	tok, scope, ok := t.stubToken(rec, body, encodings, path)
	if !ok {
		t.denyStatus(w, ev, reasonAgentRefresh, http.StatusUnauthorized)
		return
	}
	answer, err := json.Marshal(struct {
		AccessToken string `json:"access_token"`
	}{tok})
	if err != nil {
		t.denyStatus(w, ev, reasonAgentRefresh, http.StatusUnauthorized)
		return
	}
	ev.Lease, ev.Scope, ev.Secret = scope.Lease, scope.ScopeName, scope.Secret
	ev.Decision, ev.Reason = "allow", reasonAgentRefresh
	if err := t.h.cfg.Audit.Write(ev); err != nil {
		t.h.cfg.ErrorLog.Printf("credenza: proxy: audit log write failed, agent refresh not answered: %v", err)
		http.Error(w, "credenza: audit log unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	w.Write(answer)
}

// stubToken returns the refresh_token of body, in the first of encodings
// that yields a valid one (see serveAgentRefresh), with its scope.
func (t *tunnel) stubToken(rec client.Client, body []byte, encodings []string, path string) (string, token.Scope, bool) {
	for _, enc := range encodings {
		tok, ok := refreshTokenIn(body, enc)
		if !ok {
			continue
		}
		scope, ok := t.h.cfg.Tokens.Lookup(tok)
		if !ok || !t.presents(rec, scope) {
			continue
		}
		p, ok := t.h.cfg.Profile(scope.Secret)
		if ok && p.AgentRefresh == "stub" && strings.ToLower(p.TokenHost()) == t.host &&
			p.AgentRefreshPath == path && p.Encoding == enc {
			return tok, scope, true
		}
	}
	return "", token.Scope{}, false
}

// refreshTokenIn returns the one non-empty refresh_token member of body
// in encoding ("json" or "form"). A body that does not decode, or holds
// the member twice, has none.
func refreshTokenIn(body []byte, encoding string) (string, bool) {
	switch encoding {
	case "json":
		// json/v2 rejects duplicate members and matches names exactly.
		var v struct {
			RefreshToken *string `json:"refresh_token"`
		}
		if json.Unmarshal(body, &v) != nil || v.RefreshToken == nil || *v.RefreshToken == "" {
			return "", false
		}
		return *v.RefreshToken, true
	case "form":
		q, err := url.ParseQuery(string(body))
		if err != nil || len(q["refresh_token"]) != 1 || q["refresh_token"][0] == "" {
			return "", false
		}
		return q["refresh_token"][0], true
	}
	return "", false
}
