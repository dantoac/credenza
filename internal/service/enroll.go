// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"crypto/ed25519"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/dantoac/credenza/internal/audit"
	"github.com/dantoac/credenza/internal/sign"
)

// Bounds of the pending enrollments, kept in memory only: enroll is not
// authenticated, so the set must not grow without limit.
const (
	MaxPending = 16
	PendingTTL = 15 * time.Minute
)

// PendingInfo describes a key waiting for the owner's approval.
type PendingInfo struct {
	Fingerprint string
	Addr        netip.Addr
	Since       time.Time
}

type pendingKey struct {
	pub   ed25519.PublicKey
	addr  netip.Addr
	since time.Time
}

// Enroll records pub, sent from addr, as waiting for approval and returns
// its fingerprint. A pending key keeps the address and time of its first
// enroll and expires PendingTTL after it: a re-enroll, from any address,
// changes nothing and only returns the fingerprint. With MaxPending keys
// pending, a new one is ErrConflict. A key that already belongs to a
// client adds nothing. The audit event "enroll" carries addr and the
// fingerprint. Enroll is not authenticated, so the audit lines it writes
// are bounded: one per key that becomes pending, and one deny "full" each
// time the set fills, not one per refused key.
func (s *Service) Enroll(pub ed25519.PublicKey, addr netip.Addr) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", usage("public key is %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	fp := sign.Fingerprint(pub)
	if keyHolder(s.State.View(), fp) != "" {
		return fp, nil
	}
	ev := audit.Event{Event: "enroll", Addr: addr.String(), Reason: "fp=" + fp, Decision: "allow"}
	now := s.now()
	s.enrollMu.Lock()
	s.prunePending(now)
	_, known := s.pending[fp]
	full := !known && len(s.pending) >= MaxPending
	quiet := known
	switch {
	case full:
		quiet = s.fullLogged
		s.fullLogged = true
	case !known:
		if s.pending == nil {
			s.pending = map[string]pendingKey{}
		}
		s.pending[fp] = pendingKey{pub: slices.Clone(pub), addr: addr, since: now}
	}
	s.enrollMu.Unlock()
	if full {
		ev.Decision, ev.Reason = "deny", "full"
	}
	if !quiet {
		if err := s.Audit.Write(ev); err != nil {
			return "", err
		}
	}
	if full {
		return "", conflict("%d enrollments are pending; try again later", MaxPending)
	}
	return fp, nil
}

// Pending returns the keys waiting for approval, oldest first.
func (s *Service) Pending() []PendingInfo {
	now := s.now()
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	s.prunePending(now)
	out := make([]PendingInfo, 0, len(s.pending))
	for _, fp := range slices.Sorted(maps.Keys(s.pending)) {
		k := s.pending[fp]
		out = append(out, PendingInfo{Fingerprint: fp, Addr: k.addr, Since: k.since})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Since.Before(out[j].Since) })
	return out
}

// KeyFor returns the key with fingerprint fp and the name of its client,
// or an empty name for a key still pending; false when neither.
func (s *Service) KeyFor(fp string) (ed25519.PublicKey, string, bool) {
	d := s.State.View()
	if name := keyHolder(d, fp); name != "" {
		pub, _ := clientKey(d.Clients[name])
		return pub, name, true
	}
	if pub, ok := s.pendingKey(fp); ok {
		return pub, "", true
	}
	return nil, "", false
}

// pendingKey returns a copy of the live pending key with fingerprint fp.
func (s *Service) pendingKey(fp string) (ed25519.PublicKey, bool) {
	now := s.now()
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	s.prunePending(now)
	k, ok := s.pending[fp]
	if !ok {
		return nil, false
	}
	return slices.Clone(k.pub), true
}

// dropPending forgets the pending key with fingerprint fp.
func (s *Service) dropPending(fp string) {
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()
	delete(s.pending, fp)
	s.fullLogged = false
}

// prunePending drops the pending keys older than PendingTTL and rearms
// the deny "full" line when the set is below MaxPending. s.enrollMu must
// be held.
func (s *Service) prunePending(now time.Time) {
	maps.DeleteFunc(s.pending, func(_ string, k pendingKey) bool {
		return !now.Before(k.since.Add(PendingTTL))
	})
	if len(s.pending) < MaxPending {
		s.fullLogged = false
	}
}
