// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net/http"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/refresh"
)

// SecretSource gives the proxy the value to inject for a secret. The
// proxy asks on every request, with the request's context, and never
// keeps a value between requests. *refresh.Source implements it.
type SecretSource interface {
	// Value returns the value of the secret name, the scheme that goes
	// before it and whether the secret is renewable. refresh.ErrNoSecret
	// means no such secret; refresh.ErrNeedsLogin means the secret needs
	// a new login; any other error means it could not be renewed now.
	Value(ctx context.Context, name string) (value, scheme string, renewable bool, err error)
	// Stale tells the source that the upstream refused used, the value
	// of name, with 401.
	Stale(name, used string)
}

// Deny reasons of the secret step.
const (
	reasonNeedsLogin = "needs-login" // the renewable secret needs a new login
	reasonRefresh    = "refresh"     // the renewable secret could not be renewed now
)

// secretValue asks the source for the value of the secret name. On
// failure it denies the request (403 secret when there is no value, 503
// with a fixed line when a renewable secret cannot give one) and returns
// false; nothing is forwarded.
func (t *tunnel) secretValue(ctx context.Context, w http.ResponseWriter, ev audit.Event, name string) (value, scheme string, renewable, ok bool) {
	value, scheme, renewable, err := t.h.cfg.Secret.Value(ctx, name)
	switch {
	case errors.Is(err, refresh.ErrNoSecret), err == nil && value == "":
		t.deny(w, ev, reasonSecret)
	case errors.Is(err, refresh.ErrNeedsLogin):
		t.unavailable(w, ev, reasonNeedsLogin, "credenza: secret "+name+" needs a new login")
	case err != nil:
		t.unavailable(w, ev, reasonRefresh, "credenza: secret "+name+" could not be renewed; try again")
	default:
		return value, scheme, renewable, true
	}
	return "", "", false, false
}

// unavailable audits a deny with reason and answers 503 with body, which
// names the secret and never carries a value.
func (t *tunnel) unavailable(w http.ResponseWriter, ev audit.Event, reason, body string) {
	t.h.audit(ev, reason)
	if t.denies++; t.denies >= maxTunnelDenies {
		w.Header().Set("Connection", "close")
	}
	http.Error(w, body, http.StatusServiceUnavailable)
}
