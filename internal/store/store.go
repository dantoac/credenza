// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package store keeps the server identity, the CA, the secrets with their
// bindings, the scopes and the clients in one file encrypted with
// AES-256-GCM under a PBKDF2-HMAC-SHA256 key.
//
// File layout (big endian); the 37 header bytes are the GCM additional data:
//
//	0   4  magic "CRZS"
//	4   1  format version 1
//	5   4  PBKDF2 iterations (uint32)
//	9   16 salt
//	25  12 nonce
//	37  .. ciphertext plus 16-byte tag of json.Marshal(Data)
package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
)

// Data is the plaintext content of the store.
type Data struct {
	Version int `json:"version"` // DataVersion
	// Generation counts the commits that changed what a snapshot depends
	// on (see DependencyHash). Zero means no scope and no client was ever
	// stored; state.State.Apply raises it, nothing else should.
	Generation uint64 `json:"generation"`
	// Counter is the restore counter: Save and state.State.ApplyGen
	// raise it on every save and write it to the counter file too (see
	// CounterPath and LoadChecked). It is not part of DependencyHash.
	Counter uint64 `json:"counter,omitempty"`
	// Writers holds the writer epoch of each client with a key, by name.
	// See Writer.
	Writers  map[string]Writer `json:"writers,omitempty"`
	Identity *Identity         `json:"identity,omitempty"`
	CA       *CA               `json:"ca,omitempty"`
	// ProxyCA signs the proxy listener's certificate; serve creates it
	// for its -proxy-name list. See ca.NewProxy.
	ProxyCA *CA                     `json:"proxy_ca,omitempty"`
	Secrets map[string]Secret       `json:"secrets"`
	Scopes  map[string]policy.Scope `json:"scopes"`
	// Retired marks the scopes their writer left out of its desired set
	// while a lease of them lived: they stay for those leases and take no
	// new one. Only true values are stored.
	Retired map[string]bool          `json:"retired,omitempty"`
	Clients map[string]client.Client `json:"clients"`
	// Profiles are the owner's refresh profiles; built-in profiles are
	// not stored. See ProfileOf.
	Profiles map[string]policy.Profile `json:"profiles,omitempty"`
}

// Identity holds the server's Ed25519 private key as PKCS#8 PEM.
type Identity struct {
	KeyPEM string `json:"key_pem"`
}

// Secret types. An empty Type reads as TypeStatic.
const (
	TypeStatic  = "static"
	TypeRefresh = "refresh"
)

// Secret is a credential and the binding that says where it may be sent.
// A static secret holds its value. A renewable one holds an OAuth refresh
// token, the name of the profile that renews it and the public metadata
// that profile requires; its access token lives only in serve's memory.
type Secret struct {
	Type         string            `json:"type,omitempty"`          // TypeStatic (or empty) or TypeRefresh
	Value        string            `json:"value,omitempty"`         // static only
	RefreshToken string            `json:"refresh_token,omitempty"` // renewable only
	Profile      string            `json:"profile,omitempty"`       // renewable only; see Data.ProfileOf
	Meta         map[string]string `json:"meta,omitempty"`          // renewable only; see policy.CheckMeta
	policy.Binding
}

// Renewable reports whether s is renewed with a refresh token.
func (s Secret) Renewable() bool {
	return s.Type == TypeRefresh
}

// CA holds the CA certificate and private key in PEM form.
type CA struct {
	CertPEM string `json:"cert_pem"`
	KeyPEM  string `json:"key_pem"`
}

const (
	MinIterations = 100_000
	MaxIterations = 10_000_000
)

// DefaultIterations is used by Save. Tests may lower it to MinIterations.
var DefaultIterations = 600_000

// ErrWrongPassphrase is returned for any authentication failure, so a
// wrong passphrase and a modified file look the same.
var ErrWrongPassphrase = errors.New("wrong passphrase or corrupted store")

// ErrNotSynced is matched (errors.Is) by the error of WriteFile and Save
// when the file was replaced and only the sync of its directory failed:
// the new content is in place, and a power cut may bring the old one back.
// After any other error of theirs the file is as it was.
var ErrNotSynced = errors.New("store saved, but syncing its directory failed")

// ErrLocked is matched (errors.Is) by the error of Lock when another
// process holds the lock. Lock does not wait, so the caller may retry.
var ErrLocked = errors.New("store is locked by another credenza process")

// lockedError is Lock's error for a held lock; its text names the store.
type lockedError struct{ path string }

func (e *lockedError) Error() string {
	return fmt.Sprintf("store %s is locked by another credenza process", e.path)
}

func (e *lockedError) Is(target error) bool { return target == ErrLocked }

// DataVersion is the version of Data this credenza reads and writes.
// Version 4 added Generation, Writers and Retired; Open migrates version 3.
const DataVersion = 4

// ErrLegacy is returned by Open for a store written by credenza 2.
var ErrLegacy = errors.New("store is from credenza 2; run credenza migrate")

const (
	magic         = "CRZS"
	formatVersion = 1
	dataVersion   = DataVersion
	saltSize      = 16
	nonceSize     = 12
	tagSize       = 16
	keySize       = 32
	headerSize    = 4 + 1 + 4 + saltSize + nonceSize
)

var secretName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidSecretName reports whether name is usable as a secret name.
func ValidSecretName(name string) bool {
	return secretName.MatchString(name)
}

// Seal encrypts d under passphrase with iter PBKDF2 iterations, a new
// random salt and a new random nonce.
func Seal(d *Data, passphrase string, iter int) ([]byte, error) {
	plain, err := encode(d)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return sealPlain(plain, passphrase, iter)
}

// encode checks d and returns its JSON, which the caller clears.
func encode(d *Data) ([]byte, error) {
	if d == nil {
		return nil, errors.New("store data is nil")
	}
	if d.Version != dataVersion {
		return nil, fmt.Errorf("store data must have version %d", dataVersion)
	}
	plain, err := json.Marshal(d)
	if err != nil {
		return nil, errors.New("cannot encode store data")
	}
	return plain, nil
}

// sealPlain encrypts plain as Seal does.
func sealPlain(plain []byte, passphrase string, iter int) ([]byte, error) {
	if err := checkIterations(int64(iter)); err != nil {
		return nil, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("read random salt: %w", err)
	}
	aead, err := newAEAD(passphrase, salt, iter)
	if err != nil {
		return nil, err
	}
	return sealWith(aead, salt, iter, plain)
}

// sealWith encrypts plain with aead, derived from salt and iter, under a
// new random nonce.
func sealWith(aead cipher.AEAD, salt []byte, iter int, plain []byte) ([]byte, error) {
	header := make([]byte, headerSize, headerSize+len(plain)+tagSize)
	copy(header, magic)
	header[4] = formatVersion
	binary.BigEndian.PutUint32(header[5:9], uint32(iter))
	copy(header[9:25], salt)
	nonce := header[25:37]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("read random nonce: %w", err)
	}
	// Seal forbids dst and additionalData to overlap, so the AAD is a copy.
	return aead.Seal(header, nonce, plain, bytes.Clone(header)), nil
}

// Open decrypts a blob made by Seal. Any authentication failure returns
// ErrWrongPassphrase without a cause. A credenza 2 store returns ErrLegacy.
// Data version 3 is migrated to DataVersion in memory (see migrateV3);
// the file changes on the next Save. A version 3 store that fails the
// migration preflight is an error wrapping ErrPreflight. The data is
// validated, which also fills each grant's TTL; data that fails
// validation is an error.
func Open(blob []byte, passphrase string) (*Data, error) {
	if bytes.HasPrefix(blob, []byte(magicV2)) {
		return nil, ErrLegacy
	}
	plain, err := open(blob, magic, formatVersion, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	var d Data
	if err := json.Unmarshal(plain, &d); err != nil {
		// The cause text could quote plaintext bytes.
		return nil, errors.New("cannot decode store data")
	}
	migrated := d.Version == 3
	if d.Version != dataVersion && !migrated {
		return nil, fmt.Errorf("unsupported store data version %d", d.Version)
	}
	if d.Secrets == nil {
		d.Secrets = map[string]Secret{}
	}
	if d.Scopes == nil {
		d.Scopes = map[string]policy.Scope{}
	}
	if d.Clients == nil {
		d.Clients = map[string]client.Client{}
	}
	if migrated {
		if err := migrateV3(&d); err != nil {
			return nil, err
		}
	}
	if err := d.Validate(); err != nil {
		return nil, fmt.Errorf("invalid store data: %w", err)
	}
	return &d, nil
}

// open checks the header of blob against magic and version and returns
// the decrypted payload, which the caller clears.
func open(blob []byte, magic string, version byte, passphrase string) ([]byte, error) {
	if len(blob) < headerSize+tagSize {
		return nil, errors.New("store file too short")
	}
	if !bytes.Equal(blob[:4], []byte(magic)) {
		return nil, errors.New("not a credenza store file")
	}
	if blob[4] != version {
		return nil, fmt.Errorf("unsupported store format version %d", blob[4])
	}
	iter := binary.BigEndian.Uint32(blob[5:9])
	if err := checkIterations(int64(iter)); err != nil {
		return nil, err
	}
	header := blob[:headerSize]
	aead, err := newAEAD(passphrase, header[9:25], int(iter))
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, header[25:37], blob[headerSize:], header)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return plain, nil
}

// ProfileOf returns the refresh profile called name: a built-in one
// first, then one of d.Profiles.
func (d *Data) ProfileOf(name string) (policy.Profile, bool) {
	if p, ok := policy.BuiltinProfile(name); ok {
		return p, true
	}
	p, ok := d.Profiles[name]
	return p, ok
}

// Validate is ValidateContent plus the generation rule: generation 0
// holds no scope and no client.
func (d *Data) Validate() error {
	if err := d.ValidateContent(); err != nil {
		return err
	}
	if d.Generation == 0 && (len(d.Scopes) > 0 || len(d.Clients) > 0) {
		return errors.New("store data at generation 0 holds scopes or clients")
	}
	return nil
}

// ValidateContent checks names, stored profiles, secrets with their
// bindings and profiles, scopes against the secrets, that every retired
// scope exists, client records, that
// every scope, secret and client a client names exists, that no two
// clients have overlapping prefixes (see checkPrefixes) and the writer
// records. Validating a scope also sets its grants' TTL. A change checks
// its content with it before state.State.ApplyGen sets the generation,
// then the result with Validate.
func (d *Data) ValidateContent() error {
	if d.Version != dataVersion {
		return fmt.Errorf("store data must have version %d", dataVersion)
	}
	for _, name := range slices.Sorted(maps.Keys(d.Profiles)) {
		if !policy.ValidProfileName(name) {
			return fmt.Errorf("invalid profile name %q", name)
		}
		if _, ok := policy.BuiltinProfile(name); ok {
			return fmt.Errorf("profile %q: name is reserved for a built-in profile", name)
		}
		if err := d.Profiles[name].Validate(); err != nil {
			return fmt.Errorf("profile %q: %w", name, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Secrets)) {
		if !ValidSecretName(name) {
			return fmt.Errorf("invalid secret name %q", name)
		}
		if err := d.validateSecret(name, d.Secrets[name]); err != nil {
			return err
		}
	}
	binding := func(name string) (policy.Binding, bool) {
		s, ok := d.Secrets[name]
		return s.Binding, ok
	}
	for _, name := range slices.Sorted(maps.Keys(d.Scopes)) {
		if !policy.ValidScopeName(name) {
			return fmt.Errorf("invalid scope name %q", name)
		}
		s := d.Scopes[name]
		if err := s.Validate(binding); err != nil {
			return fmt.Errorf("scope %q: %w", name, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Retired)) {
		if _, ok := d.Scopes[name]; !ok {
			return fmt.Errorf("retired scope %q does not exist", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(d.Clients)) {
		if !client.ValidName(name) {
			return fmt.Errorf("invalid client name %q", name)
		}
		c := d.Clients[name]
		if err := c.Validate(); err != nil {
			return fmt.Errorf("client %q: %w", name, err)
		}
		for _, s := range c.Mint {
			if _, ok := d.Scopes[s]; !ok {
				return fmt.Errorf("client %q: mint: scope %q does not exist", name, s)
			}
		}
		if c.DefaultScope != "" {
			if _, ok := d.Scopes[c.DefaultScope]; !ok {
				return fmt.Errorf("client %q: default_scope: scope %q does not exist", name, c.DefaultScope)
			}
		}
		for _, s := range c.ScopeSecrets {
			if _, ok := d.Secrets[s]; !ok {
				return fmt.Errorf("client %q: scope_secrets: secret %q does not exist", name, s)
			}
		}
		for _, a := range c.Accept {
			if _, ok := d.Clients[a]; !ok {
				return fmt.Errorf("client %q: accept: client %q does not exist", name, a)
			}
		}
	}
	if err := d.checkWriters(); err != nil {
		return err
	}
	return checkPrefixes(d.Clients)
}

// validateSecret checks one secret's type, the fields its type allows,
// its binding and, for a renewable secret, its profile and metadata.
// Errors name fields, never their values.
func (d *Data) validateSecret(name string, s Secret) error {
	switch s.Type {
	case "", TypeStatic:
		if s.RefreshToken != "" || s.Profile != "" || len(s.Meta) > 0 {
			return fmt.Errorf("secret %q: a static secret has no refresh_token, profile or meta", name)
		}
	case TypeRefresh:
		if s.Value != "" {
			return fmt.Errorf("secret %q: a renewable secret has no value", name)
		}
		if s.RefreshToken == "" {
			return fmt.Errorf("secret %q: a renewable secret needs a refresh_token", name)
		}
	default:
		return fmt.Errorf("secret %q: type %q must be %q or %q", name, s.Type, TypeStatic, TypeRefresh)
	}
	if err := s.Binding.Validate(); err != nil {
		return fmt.Errorf("secret %q: %w", name, err)
	}
	if !s.Renewable() {
		return nil
	}
	if s.Header != "Authorization" {
		return fmt.Errorf("secret %q: a renewable secret travels in header Authorization, not %q", name, s.Header)
	}
	p, ok := d.ProfileOf(s.Profile)
	if !ok {
		return fmt.Errorf("secret %q: profile %q does not exist", name, s.Profile)
	}
	if err := policy.CheckMeta(s.Meta); err != nil {
		return fmt.Errorf("secret %q: %w", name, err)
	}
	for _, k := range p.Meta {
		if _, ok := s.Meta[k]; !ok {
			return fmt.Errorf("secret %q: meta %q is required by profile %q", name, k, s.Profile)
		}
	}
	return nil
}

// Clone returns a deep copy of d; nothing in the copy shares memory with d.
func (d *Data) Clone() *Data {
	if d == nil {
		return nil
	}
	c := &Data{Version: d.Version, Generation: d.Generation, Counter: d.Counter, Writers: maps.Clone(d.Writers), Retired: maps.Clone(d.Retired)}
	if d.Identity != nil {
		id := *d.Identity
		c.Identity = &id
	}
	if d.CA != nil {
		ca := *d.CA
		c.CA = &ca
	}
	if d.ProxyCA != nil {
		ca := *d.ProxyCA
		c.ProxyCA = &ca
	}
	if d.Secrets != nil {
		c.Secrets = make(map[string]Secret, len(d.Secrets))
		for k, s := range d.Secrets {
			s.Hosts = slices.Clone(s.Hosts)
			s.DenyPaths = slices.Clone(s.DenyPaths)
			s.Meta = maps.Clone(s.Meta)
			c.Secrets[k] = s
		}
	}
	if d.Scopes != nil {
		c.Scopes = make(map[string]policy.Scope, len(d.Scopes))
		for k, s := range d.Scopes {
			c.Scopes[k] = cloneScope(s)
		}
	}
	if d.Clients != nil {
		c.Clients = make(map[string]client.Client, len(d.Clients))
		for k, cl := range d.Clients {
			cl.Perms = slices.Clone(cl.Perms)
			cl.From = slices.Clone(cl.From)
			cl.Mint = slices.Clone(cl.Mint)
			cl.Accept = slices.Clone(cl.Accept)
			cl.ScopeSecrets = slices.Clone(cl.ScopeSecrets)
			c.Clients[k] = cl
		}
	}
	if d.Profiles != nil {
		c.Profiles = make(map[string]policy.Profile, len(d.Profiles))
		for k, p := range d.Profiles {
			p.Extra = maps.Clone(p.Extra)
			p.Lifetime = slices.Clone(p.Lifetime)
			p.Meta = slices.Clone(p.Meta)
			c.Profiles[k] = p
		}
	}
	return c
}

func cloneScope(s policy.Scope) policy.Scope {
	if s.Grants == nil {
		return s
	}
	grants := make([]policy.Grant, len(s.Grants))
	for i, g := range s.Grants {
		g.Unset = slices.Clone(g.Unset)
		g.LocalLogin = slices.Clone(g.LocalLogin)
		if g.Allow != nil {
			rules := make([]policy.Rule, len(g.Allow))
			for j, r := range g.Allow {
				r.Methods = slices.Clone(r.Methods)
				r.Paths = slices.Clone(r.Paths)
				rules[j] = r
			}
			g.Allow = rules
		}
		grants[i] = g
	}
	return policy.Scope{Grants: grants}
}

func checkIterations(iter int64) error {
	if iter < MinIterations || iter > MaxIterations {
		return fmt.Errorf("store iterations %d out of range [%d, %d]", iter, MinIterations, MaxIterations)
	}
	return nil
}

func newAEAD(passphrase string, salt []byte, iter int) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, iter, keySize)
	if err != nil {
		return nil, errors.New("cannot derive store key")
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Load reads and decrypts the store at path and checks its restore
// counter: it is LoadChecked without the reason. A missing file gives an
// error that wraps fs.ErrNotExist.
func Load(path, passphrase string) (*Data, error) {
	d, _, err := LoadChecked(path, passphrase)
	return d, err
}

// Save sets d.Counter to the next restore counter (NextCounter at the
// current time), seals d with DefaultIterations, a new salt and a new
// nonce, replaces path atomically with a 0600 file and then writes the
// counter file. See ErrNotSynced and ErrCounterNotSaved; after any other
// error the store file is as it was. d.Counter keeps the new value even
// then.
func Save(path string, d *Data, passphrase string) error {
	next, err := NextCounter(path, d, time.Now())
	if err != nil {
		return err
	}
	d.Counter = next
	blob, err := Seal(d, passphrase, DefaultIterations)
	if err != nil {
		return err
	}
	return Commit(path, blob, next)
}

// Commit writes blob, a sealed store whose restore counter is n (from
// NextCounter), over path with WriteFile and then n to the counter file,
// as Save does. A failure of the counter file after the store was
// replaced wraps ErrCounterNotSaved, joined to ErrNotSynced when that
// also happened.
func Commit(path string, blob []byte, n uint64) error {
	warn := WriteFile(path, blob)
	if warn != nil && !errors.Is(warn, ErrNotSynced) {
		return warn
	}
	if err := WriteCounter(path, n); err != nil {
		err = fmt.Errorf("%w: %w", ErrCounterNotSaved, err)
		if warn != nil {
			err = fmt.Errorf("%w; %w", warn, err)
		}
		return err
	}
	return warn
}

// WriteFile replaces path atomically with a 0600 file holding blob, a
// sealed store. See ErrNotSynced.
func WriteFile(path string, blob []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".store-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(blob); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("%w: %w", ErrNotSynced, err)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Lock takes an exclusive, non-blocking flock on path+".lock". The
// returned unlock releases it and is safe to call more than once.
func Lock(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, &lockedError{path: path}
		}
		return nil, fmt.Errorf("lock %s: %w", path+".lock", err)
	}
	var once sync.Once
	return func() { once.Do(func() { f.Close() }) }, nil
}
