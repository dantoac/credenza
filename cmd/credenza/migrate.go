// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/dantoac/credenza/internal/client"
	"github.com/dantoac/credenza/internal/policy"
	"github.com/dantoac/credenza/internal/sign"
	"github.com/dantoac/credenza/internal/store"
)

// migrateRename is os.Rename; the tests replace it to fail a step.
var migrateRename = os.Rename

// v2Magic starts a credenza 2 store; v3Magic starts a credenza 3 one.
const (
	v2Magic = "FBST"
	v3Magic = "CRZS"
)

// migrateResult is what migrate reports once the store is converted.
type migrateResult struct {
	scopes      []string // scope names, sorted
	grants      map[string]int
	unbound     []string // secrets no grant uses, sorted
	fingerprint string
	storeCopy   string
	policyCopy  string
}

func (c *cli) migrate(args []string) int {
	cmd := newCommand("migrate", "credenza migrate [-dir <dir>] [-policy <file>]")
	policyFile := cmd.fs.String("policy", "", "credenza 2 policy file (default <dir>/policy.json)")
	if code, ok := c.parse(cmd, args, 0); !ok {
		return code
	}
	pol := *policyFile
	if pol == "" {
		pol = filepath.Join(*cmd.dir, "policy.json")
	}
	res, err := c.migrateStore(*cmd.dir, pol)
	if err != nil {
		return c.fail(err)
	}
	for _, name := range res.scopes {
		fmt.Fprintf(c.e.stdout, "scope %s: %d grant(s)\n", name, res.grants[name])
	}
	for _, name := range res.unbound {
		fmt.Fprintf(c.e.stdout, "secret %s: no destination host; unusable until it is bound (see credenza secret add -replace)\n", name)
	}
	fmt.Fprintf(c.e.stdout, "server fingerprint: %s\n", res.fingerprint)
	return c.done("migrated to credenza 3; the credenza 2 files are kept as %s and %s", res.storeCopy, res.policyCopy)
}

// migrateStore converts the credenza 2 store in dir and the policy file at
// polPath. Every step that can fail comes before the first change to the
// files in place, and the changes are ordered so that a failure at any one
// leaves the credenza 2 store and policy where they were.
func (c *cli) migrateStore(dir, polPath string) (*migrateResult, error) {
	if err := refuseServingV2(dir); err != nil {
		return nil, err
	}
	path, err := storePath(dir)
	if err != nil {
		return nil, err
	}
	// The lock comes before the read, so a starting serve cannot slip in
	// between the read and the rename.
	unlock, err := store.Lock(path)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Once more under the lock: a serve may have started meanwhile.
	if err := refuseServingV2(dir); err != nil {
		return nil, err
	}
	if err := checkV2File(path); err != nil {
		return nil, err
	}
	storeCopy, policyCopy := path+".v2", polPath+".v2"
	for _, p := range []string{storeCopy, policyCopy} {
		if _, err := os.Lstat(p); err == nil {
			return nil, fmt.Errorf("%s already exists; move it away first", p)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	scopes, err := readV1Policy(polPath)
	if err != nil {
		return nil, err
	}
	old, pass, err := c.unlockV2(path)
	if err != nil {
		return nil, err
	}
	d, unbound, err := convertV2(old, scopes)
	if err != nil {
		return nil, err
	}
	if d.Identity, err = newIdentity(); err != nil {
		return nil, err
	}
	key, err := identityKey(d)
	if err != nil {
		return nil, err
	}

	// The credenza 3 store goes to a temporary file first, and is read
	// back before anything in place moves.
	tmp := path + ".v3.tmp"
	if err := c.save(tmp, d, pass); err != nil {
		return nil, err
	}
	if _, err := store.Load(tmp, pass); err != nil {
		os.Remove(tmp)
		return nil, fmt.Errorf("check the new store: %w", err)
	}
	// After this point Ctrl-C is not looked at: the renames below are
	// short and must not stop half way.
	if c.ctx.Err() != nil {
		os.Remove(tmp)
		return nil, errInterrupted
	}
	if err := swapStores(path, tmp, polPath, storeCopy, policyCopy); err != nil {
		return nil, err
	}
	syncDirBestEffort(dir)
	// A credenza 2 serve that died leaves its socket behind.
	if err := os.Remove(filepath.Join(dir, "run", "broker.sock")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintln(c.e.stderr, "credenza: warning: cannot remove run/broker.sock")
	}

	res := &migrateResult{
		scopes:      slices.Sorted(maps.Keys(d.Scopes)),
		grants:      map[string]int{},
		unbound:     unbound,
		fingerprint: sign.Fingerprint(key.Public().(ed25519.PublicKey)),
		storeCopy:   storeCopy,
		policyCopy:  policyCopy,
	}
	for name, s := range d.Scopes {
		res.grants[name] = len(s.Grants)
	}
	return res, nil
}

// swapStores renames the policy and the store to their .v2 names and the
// temporary credenza 3 store to path, in that order. When a step fails it
// undoes the earlier ones, so the credenza 2 files end where they started,
// and removes the temporary file.
func swapStores(path, tmp, polPath, storeCopy, policyCopy string) error {
	if err := migrateRename(polPath, policyCopy); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("keep the credenza 2 policy: %w", err)
	}
	if err := migrateRename(path, storeCopy); err != nil {
		os.Remove(tmp)
		return undo(fmt.Errorf("keep the credenza 2 store: %w", err), policyCopy, polPath)
	}
	if err := migrateRename(tmp, path); err != nil {
		os.Remove(tmp)
		return undo(fmt.Errorf("install the credenza 3 store: %w", err), storeCopy, path, policyCopy, polPath)
	}
	return nil
}

// undo renames back each from/to pair of pairs in order and returns cause,
// extended when a rename back fails.
func undo(cause error, pairs ...string) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		if err := os.Rename(pairs[i], pairs[i+1]); err != nil {
			return fmt.Errorf("%w; restoring %s also failed, move it back by hand", cause, pairs[i+1])
		}
	}
	return cause
}

// refuseServingV2 fails when a serve runs on dir: a credenza 3 one answers
// on run/admin.sock and a credenza 2 one on run/broker.sock.
func refuseServingV2(dir string) error {
	if serving(adminSocket(dir)) || serving(filepath.Join(dir, "run", "broker.sock")) {
		return fmt.Errorf("credenza serve is running on %s; stop it before migrating", dir)
	}
	return nil
}

// checkV2File fails before any prompt unless the file at path is a
// credenza 2 store.
func checkV2File(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, len(v2Magic))
	n, _ := f.Read(head)
	switch {
	case bytes.Equal(head[:n], []byte(v2Magic)):
		return nil
	case bytes.Equal(head[:n], []byte(v3Magic)):
		return fmt.Errorf("store %s is already credenza 3; nothing to migrate", path)
	default:
		return fmt.Errorf("store %s is not a credenza 2 store", path)
	}
}

// unlockV2 reads the passphrase and opens the credenza 2 store.
func (c *cli) unlockV2(path string) (*store.DataV2, string, error) {
	pass, err := c.prompt("passphrase: ")
	if err != nil {
		return nil, "", err
	}
	d, err := store.LoadV2(path, pass)
	if err != nil {
		return nil, "", err
	}
	return d, pass, nil
}

// v1Policy is the credenza 2 policy file: {"version":1,"projects":{name:
// [grant, ...]}}. Each project's grants are checked by policy.ParseScope.
type v1Policy struct {
	Version  int                       `json:"version"`
	Projects map[string]jsontext.Value `json:"projects"`
}

// readV1Policy reads the credenza 2 policy at path as one scope per
// project, named like the project.
func readV1Policy(path string) (map[string]policy.Scope, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("no policy at %s; pass the credenza 2 policy file with -policy", path)
		}
		return nil, err
	}
	var p v1Policy
	if err := json.Unmarshal(b, &p, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("policy: cannot decode %s: %w", path, err)
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("policy: version must be 1, got %d", p.Version)
	}
	scopes := make(map[string]policy.Scope, len(p.Projects))
	for _, name := range slices.Sorted(maps.Keys(p.Projects)) {
		if !policy.ValidScopeName(name) {
			return nil, fmt.Errorf("policy: project %q is not a valid scope name", name)
		}
		raw := append(append([]byte(`{"grants":`), p.Projects[name]...), '}')
		s, err := policy.ParseScope(raw)
		if err != nil {
			return nil, fmt.Errorf("project %q: %w", name, err)
		}
		scopes[name] = s
	}
	return scopes, nil
}

// convertV2 builds the credenza 3 data (without identity) from a credenza 2
// store and its policy. Every secret is static, bound to the union of the
// hosts of the rules that use it, in the order of the scopes' names, and
// travels in Authorization. The names of the secrets no grant uses are
// returned sorted; they keep no host.
func convertV2(old *store.DataV2, scopes map[string]policy.Scope) (*store.Data, []string, error) {
	d := &store.Data{
		Version: 3,
		CA:      old.CA,
		Secrets: make(map[string]store.Secret, len(old.Secrets)),
		Scopes:  scopes,
		Clients: map[string]client.Client{},
	}
	for name, value := range old.Secrets {
		d.Secrets[name] = store.Secret{
			Type:    store.TypeStatic,
			Value:   value,
			Binding: policy.Binding{Header: policy.CredentialHeaders[0]},
		}
	}
	used := map[string]bool{}
	for _, scopeName := range slices.Sorted(maps.Keys(scopes)) {
		for _, g := range scopes[scopeName].Grants {
			s, ok := d.Secrets[g.Secret]
			if !ok {
				return nil, nil, fmt.Errorf("policy: project %q: secret %q is not in the store", scopeName, g.Secret)
			}
			used[g.Secret] = true
			for _, r := range g.Allow {
				if !slices.Contains(s.Hosts, r.Host) {
					s.Hosts = append(s.Hosts, r.Host)
				}
			}
			d.Secrets[g.Secret] = s
		}
	}
	var unbound []string
	for _, name := range slices.Sorted(maps.Keys(d.Secrets)) {
		if !used[name] {
			unbound = append(unbound, name)
		}
	}
	return d, unbound, nil
}

// syncDirBestEffort flushes the renames in dir; the migration is already
// complete, so a failure here is not reported.
func syncDirBestEffort(dir string) {
	if f, err := os.Open(dir); err == nil {
		f.Sync()
		f.Close()
	}
}
