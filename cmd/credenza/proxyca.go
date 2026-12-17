// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/ca"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
)

// checkProxyNames verifies, for each name, a leaf of c against c's name
// constraint (ca.CA.CheckHost): CreateCertificate does not check the
// constraint, so this is what proves c can serve the proxy names. The
// error is fixed text and the name, which the flag already validated.
func checkProxyNames(c *ca.CA, names []string) error {
	for _, n := range names {
		if c.CheckHost(n) != nil {
			return fmt.Errorf("the proxy CA does not cover -proxy-name %s", n)
		}
	}
	return nil
}

// ensureProxyCA returns the proxy CA of the store when its names are
// names (sorted, no repeats). Otherwise it creates a new proxy CA for
// names, with a new key, saves it in the store and writes a "ca" audit
// event: reason "proxy-ca new" when the store had none, "proxy-ca
// reissue" when the list changed, with the store diff and one line per
// name added or removed. The name constraint is in the certificate, so a
// changed list needs a new CA; a new key also leaves the old CA, still in
// some ca.pem, unable to sign for the proxy.
func ensureProxyCA(st *state.State, auditLog *audit.Log, errLog *log.Logger, names []string, now func() time.Time) (*ca.CA, error) {
	var old []string
	reason := "proxy-ca new"
	if stored := st.View().ProxyCA; stored != nil {
		current, err := ca.Load([]byte(stored.CertPEM), []byte(stored.KeyPEM), now)
		if err != nil {
			return nil, fmt.Errorf("proxy CA in store: %w", err)
		}
		old = current.Domains()
		slices.Sort(old)
		if slices.Equal(old, names) {
			return current, nil
		}
		reason = "proxy-ca reissue"
	}
	certPEM, keyPEM, err := ca.NewProxy(names, now())
	if err != nil {
		return nil, err
	}
	diff, err := st.Apply(func(d *store.Data) error {
		d.ProxyCA = &store.CA{CertPEM: string(certPEM), KeyPEM: string(keyPEM)}
		return nil
	})
	if err != nil && !errors.Is(err, state.ErrBackup) {
		return nil, err
	}
	if err != nil {
		// Saved: only the copy under backup/ failed.
		errLog.Printf("credenza: warning: proxy CA saved, but %v", err)
	}
	for _, n := range old {
		if !slices.Contains(names, n) {
			diff = append(diff, "- proxy-name "+n)
		}
	}
	for _, n := range names {
		if !slices.Contains(old, n) {
			diff = append(diff, "+ proxy-name "+n)
		}
	}
	ev := audit.Event{Event: "ca", Actor: service.OwnerPrincipal.Name, Decision: "allow", Reason: reason, Diff: strings.Join(diff, "\n")}
	if err := auditLog.Write(ev); err != nil {
		return nil, fmt.Errorf("proxy CA saved, but its audit event was not written: %w", err)
	}
	return ca.Load(certPEM, keyPEM, now)
}
