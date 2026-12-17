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
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/store"
)

// migrateRename, migrateLink and migrateSync are os.Rename, os.Link and
// syncDir; the tests replace them to fail a step or to watch the order.
var (
	migrateRename = os.Rename
	migrateLink   = os.Link
	migrateSync   = syncDir
)

var errAlreadyV3 = errors.New("already credenza 3")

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
	noPrefix    int // grants with no token_prefix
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
		fmt.Fprintf(c.e.stdout, "unused: %s (no hosts); to bind it: credenza secret add -replace -host <host> %s (asks for the value again)\n", name, name)
	}
	if res.noPrefix > 0 {
		fmt.Fprintf(c.e.stdout, "note: %d grant(s) have no token_prefix; credenza 2 minted their tokens with the default fbt_, credenza 3 uses %s; set token_prefix on them if a consumer recognizes tokens by prefix\n", res.noPrefix, policy.DefaultTokenPrefix)
	}
	fmt.Fprintf(c.e.stdout, "server fingerprint: %s\n", res.fingerprint)
	return c.done("migrated to credenza 3; the credenza 2 files are kept as %s and %s", res.storeCopy, res.policyCopy)
}

// migrateStore converts the credenza 2 store in dir and the policy file at
// polPath. Every step that can fail comes before the first change to the
// files in place. store.enc is a complete store (credenza 2 or 3) at every
// instant: the credenza 2 files are first hard linked to their .v2 names,
// the credenza 3 store replaces store.enc in one atomic rename, and the
// policy file is removed last. A crash at any point is recovered by running
// migrate again.
func (c *cli) migrateStore(dir, polPath string) (*migrateResult, error) {
	if err := refuseServingV2(dir); err != nil {
		return nil, err
	}
	if err := checkInterrupted(dir, polPath); err != nil {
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
		if errors.Is(err, errAlreadyV3) {
			return nil, c.v3Leftovers(err, path, polPath)
		}
		return nil, err
	}
	scopes, err := readV1Policy(polPath)
	if err != nil {
		return nil, err
	}
	storeCopy, policyCopy := path+".v2", polPath+".v2"
	for _, pair := range [][2]string{{storeCopy, path}, {policyCopy, polPath}} {
		if err := checkCopy(pair[0], pair[1]); err != nil {
			return nil, err
		}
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
	err = c.save(tmp, d, pass)
	// Save wrote a restore counter file for tmp; the one of store.enc is
	// written once tmp is in place.
	os.Remove(store.CounterPath(tmp))
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if _, err := store.Load(tmp, pass); err != nil {
		os.Remove(tmp)
		return nil, fmt.Errorf("check the new store: %w", err)
	}
	// After this point Ctrl-C is not looked at: the steps below are short
	// and must not stop half way.
	if c.ctx.Err() != nil {
		os.Remove(tmp)
		return nil, errInterrupted
	}
	if err := c.swapStores(dir, path, tmp, polPath, storeCopy, policyCopy); err != nil {
		return nil, err
	}
	// A missing counter file only makes serve note it at start: a
	// migrated store has no writer to mark.
	if err := store.WriteCounter(path, d.Counter); err != nil {
		fmt.Fprintf(c.e.stderr, "credenza: warning: cannot write %s: %v\n", store.CounterPath(path), err)
	}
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
		for _, g := range s.Grants {
			if g.TokenPrefix == "" {
				res.noPrefix++
			}
		}
	}
	return res, nil
}

// swapStores installs the credenza 3 store. Order: .v2 copies of the store
// and the policy (hard links, or byte copies when the filesystem has none),
// sync, atomic rename of tmp over path, sync, remove the policy file. When a
// step before the rename fails, the copies and tmp are removed and the
// credenza 2 files are untouched; after the rename the migration is done and
// only warnings are left.
func (c *cli) swapStores(dir, path, tmp, polPath, storeCopy, policyCopy string) error {
	var made []string
	fail := func(err error) error {
		os.Remove(tmp)
		for _, p := range made {
			if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
				err = fmt.Errorf("%w; cannot remove %s, delete it by hand", err, p)
			}
		}
		return err
	}
	for _, pair := range [][2]string{{path, storeCopy}, {polPath, policyCopy}} {
		// An identical copy is left from an interrupted run (checkCopy
		// accepted it); make it afresh so its mode and links are known.
		if err := os.Remove(pair[1]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fail(fmt.Errorf("keep %s: %w", pair[1], err))
		}
		linked, err := keepCopy(pair[0], pair[1])
		if err != nil {
			return fail(fmt.Errorf("keep %s: %w", pair[1], err))
		}
		made = append(made, pair[1])
		if !linked {
			fmt.Fprintf(c.e.stderr, "credenza: note: cannot hard link %s; copied it instead\n", pair[0])
		}
	}
	// The policy may be in another directory; each directory is synced.
	dirs := []string{dir}
	if pd := filepath.Dir(polPath); pd != dir {
		dirs = append(dirs, pd)
	}
	for _, d := range dirs {
		if err := migrateSync(d); err != nil {
			return fail(fmt.Errorf("sync %s: %w", d, err))
		}
	}
	if err := migrateRename(tmp, path); err != nil {
		return fail(fmt.Errorf("install the credenza 3 store: %w", err))
	}
	// store.enc is credenza 3 from here on.
	if err := migrateSync(dir); err != nil {
		fmt.Fprintf(c.e.stderr, "credenza: warning: cannot sync %s: %v\n", dir, err)
	}
	if err := os.Remove(polPath); err != nil {
		fmt.Fprintf(c.e.stderr, "credenza: warning: cannot remove %s; delete it by hand (kept as %s)\n", polPath, policyCopy)
	} else if len(dirs) > 1 {
		if err := migrateSync(dirs[1]); err != nil {
			fmt.Fprintf(c.e.stderr, "credenza: warning: cannot sync %s: %v\n", dirs[1], err)
		}
	}
	return nil
}

// keepCopy makes dst a copy of src with the same bytes and mode: a hard
// link when it can, else a byte copy that is synced. The byte copy is
// written to dst+".tmp" and renamed, so dst is never a partial file. It
// reports which.
func keepCopy(src, dst string) (linked bool, err error) {
	if err := migrateLink(src, dst); err == nil {
		return true, nil
	}
	in, err := os.Open(src)
	if err != nil {
		return false, err
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return false, err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Chmod(st.Mode().Perm())
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
		return false, err
	}
	return false, nil
}

// checkCopy accepts a missing copy, and one whose bytes equal those of
// orig (left by an interrupted migration, which replaces it). A .tmp next
// to the copy is a byte copy cut short and gets a recovery message; any
// other copy is somebody's older file and is refused.
func checkCopy(copyPath, orig string) error {
	if _, err := os.Lstat(copyPath + ".tmp"); err == nil {
		return fmt.Errorf("%s.tmp is left from an interrupted copy of %s; delete it and run migrate again (%s is untouched)", copyPath, orig, orig)
	}
	b, err := os.ReadFile(copyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	o, err := os.ReadFile(orig)
	if err == nil && bytes.Equal(b, o) {
		return nil
	}
	return fmt.Errorf("%s already exists and differs from %s; move it away first", copyPath, orig)
}

// checkInterrupted recognizes what an interrupted migration of an earlier
// build left: a missing store.enc, or a missing policy file with its .v2
// copy. Both get a message that says how to recover.
func checkInterrupted(dir, polPath string) error {
	path := filepath.Join(dir, "store.enc")
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var left []string
	for _, p := range []string{path + ".v2", path + ".v3.tmp"} {
		if _, err := os.Lstat(p); err == nil {
			left = append(left, p)
		}
	}
	if len(left) == 0 {
		return nil
	}
	return fmt.Errorf("%s is missing and %s remain from an interrupted migration; if %s.v3.tmp exists, rename it to %s (the migration is then done, do not run migrate again), else rename %s.v2 to %s and run migrate again", path, strings.Join(left, " and "), path, path, path, path)
}

// v3Leftovers extends the already-credenza-3 error when an interrupted
// migration left the policy file behind.
func (c *cli) v3Leftovers(err error, path, polPath string) error {
	if _, serr := os.Lstat(polPath); serr != nil {
		return err
	}
	if _, serr := os.Lstat(polPath + ".v2"); serr != nil {
		return err
	}
	return fmt.Errorf("%w; an interrupted migration left %s, remove it (a copy is kept as %s.v2)", err, polPath, polPath)
}

// refuseServingV2 fails when a serve runs on dir: a credenza 3 one answers
// on run/admin.sock and a credenza 2 one on run/broker.sock.
func refuseServingV2(dir string) error {
	sockets := []string{adminSocket(dir), filepath.Join(dir, "run", "broker.sock")}
	if slices.ContainsFunc(sockets, serving) {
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
		return fmt.Errorf("%w: store %s; nothing to migrate", errAlreadyV3, path)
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
			if _, serr := os.Lstat(path + ".v2"); serr == nil {
				return nil, fmt.Errorf("no policy at %s, but %s.v2 exists (an interrupted migration); rename %s.v2 back to %s and run migrate again", path, path, path, path)
			}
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
		Version: store.DataVersion,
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
	// Generation 0 is reserved for a store that never held scopes or
	// clients (see store.Data.Generation).
	if len(d.Scopes) > 0 || len(d.Secrets) > 0 {
		d.Generation = 1
	}
	return d, unbound, nil
}

// syncDir flushes the entries of dir to disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
