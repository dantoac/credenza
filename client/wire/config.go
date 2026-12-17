// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/dantoac/credenza/v4/internal/ca"
)

// Config is an enrolled client's configuration. Key is the client's
// Ed25519 seed and ProxySecret its proxy password (empty for a client
// without the proxy permission), both in base64: the
// file is written 0600 in a 0700 directory and neither value is ever put
// in an error.
type Config struct {
	URL         string `json:"url"`
	ServerKey   string `json:"server_key"` // the server's full Ed25519 public key, base64
	Name        string `json:"name"`
	Key         string `json:"key"`
	ProxySecret string `json:"proxy_secret"`
	UnlockHint  string `json:"unlock_hint"`
	ProxyPort   int    `json:"proxy_port"`
	// ProxyName is the DNS name the proxy is reached by when it differs
	// from the host of URL (the API may be reached by IP). Empty when the
	// server published none.
	ProxyName string `json:"proxy_name,omitempty"`
}

// DefaultConfigPath is $CREDENZA_CONFIG, or client.json under credenza
// in the user's configuration directory.
func DefaultConfigPath() (string, error) {
	if p := os.Getenv("CREDENZA_CONFIG"); p != "" {
		return p, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("no client configuration path: %w; set CREDENZA_CONFIG", err)
	}
	return filepath.Join(base, "credenza", "client.json"), nil
}

// CheckDir returns an error unless dir is a directory with mode 0700. A
// missing dir is reported with an error that matches fs.ErrNotExist.
func CheckDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("directory %s has mode %04o, want 0700", dir, fi.Mode().Perm())
	}
	return nil
}

// maxConfig is the largest configuration file read.
const maxConfig = 64 << 10

// LoadConfig reads the configuration at path. It refuses a file that is
// not a regular file with mode 0600, a directory whose mode is not 0700,
// unknown members and data after the JSON object.
func LoadConfig(path string) (*Config, error) {
	// Lstat refuses a symlink; the checks are then repeated on the
	// descriptor, and SameFile ties the two, so the file read is the one
	// checked.
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("client configuration: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("client configuration %s is not a regular file", path)
	}
	if err := CheckDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("client configuration: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("client configuration: %w", err)
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("client configuration: %w", err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
		return nil, fmt.Errorf("client configuration %s is not a regular file", path)
	}
	if ffi.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("client configuration %s has mode %04o, want 0600", path, ffi.Mode().Perm())
	}
	// One byte past the limit tells a longer file from one that fills it.
	raw, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, fmt.Errorf("client configuration: %w", err)
	}
	if len(raw) > maxConfig {
		return nil, fmt.Errorf("client configuration %s is larger than %d bytes", path, maxConfig)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	// A json error names the member and the offset, never a value.
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("client configuration %s: %v", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("client configuration %s: data after the JSON object", path)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("client configuration %s: %w", path, err)
	}
	return &c, nil
}

// Save writes c to path atomically, mode 0600, and syncs the directory;
// a failure of that last sync returns a *DirSyncError with the file in
// place. It refuses a configuration without a name: one not approved
// yet. The directory is created with mode 0700 when missing; an existing
// one with another mode is refused, since LoadConfig would refuse it too.
func (c *Config) Save(path string) error {
	if err := c.check(); err != nil {
		return err
	}
	if c.Name == "" {
		return errors.New("the client configuration has no name; it is not approved yet")
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := CheckDir(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".client-*.json")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	// The file is in place: a failed sync is a *DirSyncError, which
	// callers report as a warning.
	if err := syncDir(dir); err != nil {
		return &DirSyncError{Dir: dir, Err: err}
	}
	return nil
}

// DirSyncError reports a Save whose file is in place, but whose
// directory could not be synced afterwards: the configuration works, and
// a crash before the system writes the directory may undo the rename.
// Callers treat it as a warning.
type DirSyncError struct {
	Dir string
	Err error
}

func (e *DirSyncError) Error() string {
	return "client configuration saved, but syncing its directory " + e.Dir + " failed: " + e.Err.Error()
}

func (e *DirSyncError) Unwrap() error { return e.Err }

// syncDir makes a rename in dir durable. Tests replace it.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// check validates the URL and both keys. Its errors never carry a key.
func (c *Config) check() error {
	if _, err := parseURL(c.URL); err != nil {
		return err
	}
	if _, err := c.serverKey(); err != nil {
		return err
	}
	if _, err := c.privateKey(); err != nil {
		return err
	}
	if c.ProxyName != "" {
		if err := ca.ValidProxyName(c.ProxyName); err != nil {
			return fmt.Errorf("proxy_name: %v", err)
		}
	}
	return nil
}

func (c *Config) serverKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(c.ServerKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("server_key is not a base64 Ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

func (c *Config) privateKey() (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(c.Key)
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("key is not a base64 Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// parseURL checks an API base URL: https, a host, no user, query,
// fragment or path other than "/". It returns the URL without a trailing
// slash.
func parseURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("credenza URL must be https://<host>[:<port>]")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.TrimSuffix(u.Path, "/") != "" {
		return "", errors.New("credenza URL must be https://<host>[:<port>], without a user, path or query")
	}
	return "https://" + u.Host, nil
}
