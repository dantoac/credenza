// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
)

// Writer is the fencing record of a client that holds a key. Epoch starts
// at 1 when the owner approves the client and rises each time the owner
// replaces its key (break-glass, see Rekeyed); a snapshot write must name
// the current epoch. Reauth is set in every backup copy of the store and
// by the migration of an older data version: such a store serves no
// snapshot write of the client until the owner replaces its key, which
// raises Epoch and clears Reauth.
type Writer struct {
	Epoch  uint64 `json:"epoch"`
	Reauth bool   `json:"reauth,omitempty"`
}

// Rekeyed returns w after the owner replaced the client's key at now. The
// epoch rises by one. When that clears Reauth, the store may be an old
// copy whose later epochs were used before the restore, so the epoch
// rises at least to now in Unix milliseconds: past the epochs of any
// earlier rekey, which rise by one from such a time or from 1.
func (w Writer) Rekeyed(now time.Time) Writer {
	next := w.Epoch + 1
	if w.Reauth {
		next = max(next, uint64(max(now.UnixMilli(), 0)))
	}
	return Writer{Epoch: next}
}

// ErrPreflight is matched (errors.Is) by the error of Open for a store of
// an older data version that cannot be migrated as it is.
var ErrPreflight = errors.New("store migration preflight failed")

// preflightError lists what blocks a migration; its text names clients
// and prefixes, never a secret.
type preflightError struct{ problems []string }

func (e *preflightError) Error() string {
	return fmt.Sprintf("store data version 3 cannot be migrated to version %d: %s; fix this with the previous credenza before upgrading",
		DataVersion, strings.Join(e.problems, "; "))
}

func (e *preflightError) Is(target error) bool { return target == ErrPreflight }

// migrateV3 turns data version 3 into DataVersion in place. A store with
// objects starts at generation 1, an empty one at 0, and every client
// with a key gets writer epoch 1, marked for reauthorization: an upgrade
// and an old copy restored after one look the same here, and the second
// must give no writer authority. Overlapping client prefixes, which
// version 3 allowed, are a preflight error: nothing is migrated and the
// file is left as it is.
func migrateV3(d *Data) error {
	if problems := prefixOverlaps(d.Clients); len(problems) > 0 {
		return &preflightError{problems: problems}
	}
	d.Version = DataVersion
	d.Generation = 0
	if len(d.Scopes) > 0 || len(d.Clients) > 0 || len(d.Secrets) > 0 {
		d.Generation = 1
	}
	d.Writers = nil
	for name, c := range d.Clients {
		if c.Key == "" {
			continue
		}
		if d.Writers == nil {
			d.Writers = map[string]Writer{}
		}
		d.Writers[name] = Writer{Epoch: 1, Reauth: true}
	}
	return nil
}

// checkWriters refuses a writer record of a client that does not exist
// or has no key, and an epoch of 0.
func (d *Data) checkWriters() error {
	for _, name := range slices.Sorted(maps.Keys(d.Writers)) {
		c, ok := d.Clients[name]
		if !ok || c.Key == "" {
			return fmt.Errorf("writer %q is not a client with a key", name)
		}
		if d.Writers[name].Epoch == 0 {
			return fmt.Errorf("writer %q: epoch must be at least 1", name)
		}
	}
	return nil
}

// checkPrefixes refuses two clients whose scope prefixes overlap, or
// whose host prefixes overlap (see prefixOverlaps).
func checkPrefixes(clients map[string]client.Client) error {
	if problems := prefixOverlaps(clients); len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// prefixOverlaps describes each pair of clients whose scope prefixes
// overlap, or whose host prefixes overlap. Membership under a prefix is a
// plain string prefix test, so two prefixes overlap when one starts with
// the other: "pool" and "pool2/" both hold "pool2/x". Scope and host
// prefixes are separate namespaces and are not compared with each other,
// and a client is not compared with itself.
func prefixOverlaps(clients map[string]client.Client) []string {
	names := slices.Sorted(maps.Keys(clients))
	var problems []string
	for i, a := range names {
		for _, b := range names[i+1:] {
			ca, cb := clients[a], clients[b]
			if overlap(ca.ScopePrefix, cb.ScopePrefix) {
				problems = append(problems, fmt.Sprintf("clients %q and %q have overlapping scope prefixes %q and %q", a, b, ca.ScopePrefix, cb.ScopePrefix))
			}
			if overlap(ca.HostPrefix, cb.HostPrefix) {
				problems = append(problems, fmt.Sprintf("clients %q and %q have overlapping host prefixes %q and %q", a, b, ca.HostPrefix, cb.HostPrefix))
			}
		}
	}
	return problems
}

func overlap(a, b string) bool {
	return a != "" && b != "" && (strings.HasPrefix(a, b) || strings.HasPrefix(b, a))
}

// depSecret is the public part of a secret that a scope depends on.
type depSecret struct {
	Type    string            `json:"type"`
	Profile string            `json:"profile,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
	Routing *Routing          `json:"routing,omitempty"`
	policy.Binding
}

// Routing is the public routing of a renewable secret's agent refresh:
// the agent refresh mode of its profile ("stub" or "deny"), the token URL
// and the path on its host that the proxy answers. It is all a client
// sees of the profile; GET /v1/secrets publishes the same values.
type Routing struct {
	AgentRefresh     string `json:"agent_refresh"`
	TokenURL         string `json:"token_url"`
	AgentRefreshPath string `json:"agent_refresh_path"`
}

// Routing returns the routing of sec, or nil. It is set only for a
// renewable secret whose profile (built-in or stored) exists, is valid
// and has an agent refresh mode and path; a static secret, or a renewable
// one whose profile does not intercept the agent's refresh, has none.
func (d *Data) Routing(sec Secret) *Routing {
	if !sec.Renewable() {
		return nil
	}
	pr, ok := d.ProfileOf(sec.Profile)
	if !ok || pr.AgentRefresh == "" || pr.AgentRefreshPath == "" || pr.Validate() != nil {
		return nil
	}
	return &Routing{AgentRefresh: pr.AgentRefresh, TokenURL: pr.TokenURL, AgentRefreshPath: pr.AgentRefreshPath}
}

// DependencyHash is the SHA-256 of what a snapshot of scopes and hosts
// depends on: the scopes, which of them are retired (so a plan made before
// cannot bring one back), the client records without their proxy secret,
// the public metadata of the secrets (type, binding, profile name, meta
// and the routing of an agent refresh, see Routing; never a value or
// refresh token) and the writer epochs. The rest of a profile (client
// id, extra members, lifetime, margin, encoding, scheme, and the token
// URL of a profile without agent refresh), the CA, the identity and the
// reauthorization marks are left out, so a change to them alone keeps the
// generation.
func (d *Data) DependencyHash() [32]byte {
	deps := struct {
		Scopes  map[string]policy.Scope  `json:"scopes"`
		Retired map[string]bool          `json:"retired,omitempty"`
		Clients map[string]client.Client `json:"clients"`
		Secrets map[string]depSecret     `json:"secrets"`
		Writers map[string]uint64        `json:"writers"`
	}{
		Scopes:  d.Scopes,
		Retired: d.Retired,
		Clients: make(map[string]client.Client, len(d.Clients)),
		Secrets: make(map[string]depSecret, len(d.Secrets)),
		Writers: make(map[string]uint64, len(d.Writers)),
	}
	for name, c := range d.Clients {
		c.ProxySecret = ""
		deps.Clients[name] = c
	}
	for name, s := range d.Secrets {
		typ := s.Type
		if typ == "" {
			typ = TypeStatic
		}
		deps.Secrets[name] = depSecret{Type: typ, Profile: s.Profile, Meta: s.Meta, Routing: d.Routing(s), Binding: s.Binding}
	}
	for name, w := range d.Writers {
		deps.Writers[name] = w.Epoch
	}
	// Maps encode with sorted keys, so equal sets give equal bytes.
	raw, err := json.Marshal(deps)
	if err != nil {
		// Every member is plain data that always encodes.
		panic("credenza: encode snapshot dependencies: " + err.Error())
	}
	return sha256.Sum256(raw)
}

// ScopeHash returns the SHA-256, in lowercase hex, of the JSON of sc as
// stored: two scopes with the same grants in the same order have the
// same hash. It is computed, not stored, so policy.Scope stays as it is.
func ScopeHash(sc policy.Scope) string {
	raw, err := json.Marshal(sc)
	if err != nil {
		panic("credenza: encode scope: " + err.Error())
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// SealWithBackup seals d as Seal does and, under the same derived key and
// a second nonce, a backup copy of d whose writers are all marked for
// reauthorization (see Writer). One key derivation serves both, so a
// change costs one PBKDF2 run, as before backups were marked. d is not
// changed.
func SealWithBackup(d *Data, passphrase string, iter int) (main, backup []byte, err error) {
	plain, err := encode(d)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plain)
	marked := *d
	marked.Writers = make(map[string]Writer, len(d.Writers))
	for name, w := range d.Writers {
		w.Reauth = true
		marked.Writers[name] = w
	}
	plainB, err := encode(&marked)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plainB)
	if err := checkIterations(int64(iter)); err != nil {
		return nil, nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, fmt.Errorf("read random salt: %w", err)
	}
	aead, err := newAEAD(passphrase, salt, iter)
	if err != nil {
		return nil, nil, err
	}
	if main, err = sealWith(aead, salt, iter, plain); err != nil {
		return nil, nil, err
	}
	if backup, err = sealWith(aead, salt, iter, plainB); err != nil {
		return nil, nil, err
	}
	return main, backup, nil
}
