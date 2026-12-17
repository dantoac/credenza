// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/store"
)

func TestMain(m *testing.M) {
	store.DefaultIterations = store.MinIterations
	// Test audit logs cannot carry chattr +a; tests of the warning set
	// their own fileFlags.
	fileFlags = func(string) (uint32, error) { return fsAppendFL, nil }
	os.Exit(m.Run())
}

const (
	pass    = "correct horse battery"
	newPass = "a brand new passphrase"
	canary  = "canary-2-EXAMPLE-NOT-A-SECRET"
)

type fakeIO struct {
	env
	out, errb *bytes.Buffer
	prompts   []string
}

// fakeEnv returns an env whose readSecret pops answers in order.
func fakeEnv(answers ...string) *fakeIO {
	f := &fakeIO{out: new(bytes.Buffer), errb: new(bytes.Buffer)}
	f.env = env{
		stdin:  strings.NewReader(""),
		stdout: f.out,
		stderr: f.errb,
		getenv: func(string) string { return "" },
		now:    time.Now,
		readSecret: func(ctx context.Context, prompt string) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			f.prompts = append(f.prompts, prompt)
			if len(answers) == 0 {
				return "", errors.New("no more input")
			}
			a := answers[0]
			answers = answers[1:]
			return a, nil
		},
	}
	return f
}

func (f *fakeIO) run(t *testing.T, args ...string) int {
	t.Helper()
	return run(context.Background(), args, f.env)
}

// credenza runs one command with answers and fails the test on a code other than want.
func credenza(t *testing.T, want int, answers []string, args ...string) *fakeIO {
	t.Helper()
	f := fakeEnv(answers...)
	if got := f.run(t, args...); got != want {
		t.Fatalf("%v: exit %d, want %d; stderr %q", args, got, want, f.errb)
	}
	return f
}

func initStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	credenza(t, 0, []string{pass, pass}, "init", "-dir", dir)
	return dir
}

func storeBytes(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "store.enc"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertOneLine(t *testing.T, s string) {
	t.Helper()
	if strings.Count(s, "\n") != 1 || !strings.HasSuffix(s, "\n") || len(s) < 2 {
		t.Fatalf("stderr %q is not one line", s)
	}
}

func TestInit(t *testing.T) {
	cases := []struct {
		name    string
		answers []string
		want    int
		errText string
	}{
		{"ok", []string{pass, pass}, 0, "credenza: store created at "},
		{"short", []string{"short", "short"}, 1, "at least 12"},
		{"mismatch", []string{pass, "different one here"}, 1, "do not match"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "store.enc")
			f := credenza(t, tc.want, tc.answers, "init", "-dir", dir)
			if !strings.Contains(f.errb.String(), tc.errText) {
				t.Fatalf("stderr %q, want %q", f.errb, tc.errText)
			}
			assertOneLine(t, f.errb.String())
			if tc.want != 0 {
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("store.enc exists after a failed init: %v", err)
				}
				return
			}
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
			}
			d, err := store.Load(path, pass)
			if err != nil {
				t.Fatal(err)
			}
			if len(d.Secrets) != 0 || len(d.Scopes) != 0 || len(d.Clients) != 0 || d.CA != nil {
				t.Fatalf("new store not empty: %d secrets, %d scopes, %d clients, CA %v", len(d.Secrets), len(d.Scopes), len(d.Clients), d.CA != nil)
			}
			if _, err := identityKey(d); err != nil {
				t.Fatalf("new store has no usable server identity: %v", err)
			}
		})
	}
	t.Run("exists", func(t *testing.T) {
		dir := initStore(t)
		before := storeBytes(t, dir)
		f := credenza(t, 1, []string{pass, pass}, "init", "-dir", dir)
		if !strings.Contains(f.errb.String(), "already exists") {
			t.Fatalf("stderr %q", f.errb)
		}
		if len(f.prompts) != 0 {
			t.Fatalf("prompted %v before refusing", f.prompts)
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatal("store.enc changed")
		}
	})
}

func TestSecretBadName(t *testing.T) {
	dir := initStore(t)
	for _, args := range [][]string{
		{"secret", "add", "-dir", dir, "-host", "api.example.com", "Bad Name"},
		{"secret", "rm", "-dir", dir, "Bad Name"},
	} {
		f := credenza(t, 2, []string{pass, canary}, args...)
		if len(f.prompts) != 0 {
			t.Fatalf("%v: prompted %v", args, f.prompts)
		}
		assertOneLine(t, f.errb.String())
		if strings.Contains(f.errb.String(), "Bad Name") {
			t.Fatalf("%v: invalid name quoted in stderr %q", args, f.errb)
		}
	}
}

func TestMissingStore(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"ca-cert", "-dir", dir},
		{"passwd", "-dir", dir},
	} {
		f := credenza(t, 1, []string{pass, canary}, args...)
		if !strings.Contains(f.errb.String(), "credenza init") || len(f.prompts) != 0 {
			t.Fatalf("%v: stderr %q, prompts %v", args, f.errb, f.prompts)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dir not empty: %v", entries)
	}
}

func parseCert(t *testing.T, out string) *x509.Certificate {
	t.Helper()
	b, rest := pem.Decode([]byte(out))
	if b == nil || b.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatalf("stdout is not exactly one CERTIFICATE block: %q", out)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCAInitAndCert(t *testing.T) {
	dir := initStore(t)
	f := credenza(t, 0, []string{pass}, "ca", "init", "-dir", dir, "-domains", "example.com,api.example.com")
	if !strings.Contains(f.errb.String(), "credenza: CA created; clients fetch it from credenza serve") {
		t.Fatalf("stderr %q", f.errb)
	}
	first := credenza(t, 0, []string{pass}, "ca-cert", "-dir", dir).out.String()
	c := parseCert(t, first)
	if !c.IsCA {
		t.Fatal("not a CA")
	}
	if c.Subject.CommonName != "credenza CA" {
		t.Fatalf("CN %q, want the default \"credenza CA\"", c.Subject.CommonName)
	}
	if want := []string{"example.com", "api.example.com"}; !slices.Equal(c.PermittedDNSDomains, want) {
		t.Fatalf("PermittedDNSDomains %v, want %v", c.PermittedDNSDomains, want)
	}

	f = credenza(t, 1, []string{pass}, "ca", "init", "-dir", dir, "-domains", "example.com")
	if !strings.Contains(f.errb.String(), "exists") {
		t.Fatalf("stderr %q", f.errb)
	}
	credenza(t, 0, []string{pass}, "ca", "init", "-dir", dir, "-force", "-name", "Home Lab CA", "-domains", "example.com")
	second := credenza(t, 0, []string{pass}, "ca-cert", "-dir", dir).out.String()
	if second == first {
		t.Fatal("-force kept the old certificate")
	}
	if cn := parseCert(t, second).Subject.CommonName; cn != "Home Lab CA" {
		t.Fatalf("CN %q, want -name \"Home Lab CA\"", cn)
	}
	if got := parseCert(t, second).PermittedDNSDomains; !slices.Equal(got, []string{"example.com"}) {
		t.Fatalf("PermittedDNSDomains %v", got)
	}
}

func TestCAInitRequiresScope(t *testing.T) {
	dir := initStore(t)
	cases := []struct {
		args    []string
		want    int
		errText string
	}{
		{[]string{}, 2, "-domains or -unconstrained"},
		{[]string{"-domains", ""}, 2, ""},
		{[]string{"-domains", "example.com", "-unconstrained"}, 2, ""},
		{[]string{"-domains", "Bad Host"}, 2, "Bad Host"},
		{[]string{"-domains", "example.com,"}, 2, ""},
		{[]string{"-domains", "example.com,example.com"}, 2, "duplicate"},
		{[]string{"-domains", "example.com:443"}, 2, ""},
		{[]string{"-domains", "example.com", "extra"}, 2, ""},
		{[]string{"-name", "", "-unconstrained"}, 2, "CA name is empty"},
		{[]string{"-name", " CA", "-unconstrained"}, 2, "space"},
		{[]string{"-name", "a\tb", "-unconstrained"}, 2, "control character"},
		{[]string{"-name", strings.Repeat("x", 65), "-unconstrained"}, 2, "longer than 64"},
		{[]string{"-unconstrained"}, 0, "CA created"},
	}
	for _, tc := range cases {
		args := append([]string{"ca", "init", "-dir", dir}, tc.args...)
		f := credenza(t, tc.want, []string{pass}, args...)
		if !strings.Contains(f.errb.String(), tc.errText) {
			t.Fatalf("%v: stderr %q, want %q", tc.args, f.errb, tc.errText)
		}
		if tc.want == 2 {
			assertOneLine(t, f.errb.String())
			if len(f.prompts) != 0 {
				t.Fatalf("%v: prompted %v before validating", tc.args, f.prompts)
			}
		}
	}
	c := parseCert(t, credenza(t, 0, []string{pass}, "ca-cert", "-dir", dir).out.String())
	if len(c.PermittedDNSDomains) != 0 {
		t.Fatalf("unconstrained CA has PermittedDNSDomains %v", c.PermittedDNSDomains)
	}
}

func TestInterruptedPrompt(t *testing.T) {
	cases := []struct {
		name    string
		answers []string // given before the interrupted read
		// At the interrupted read, "ctx" cancels and returns ctx.Err(), "wrapped"
		// returns a wrapped context.Canceled, and "late" cancels but still
		// returns an answer (Ctrl-C during the key derivation).
		mode string
		args func(dir string) []string
	}{
		{"passwd at passphrase", nil, "wrapped", func(d string) []string { return []string{"passwd", "-dir", d} }},
		{"passwd at repeat", []string{pass, newPass}, "wrapped", func(d string) []string { return []string{"passwd", "-dir", d} }},
		{"ca init", nil, "ctx", func(d string) []string { return []string{"ca", "init", "-dir", d, "-unconstrained"} }},
		{"ca init after passphrase", nil, "late", func(d string) []string { return []string{"ca", "init", "-dir", d, "-unconstrained"} }},
		{"ca init -domains after passphrase", nil, "late", func(d string) []string { return []string{"ca", "init", "-dir", d, "-domains", "example.com"} }},
		{"passwd after repeat", []string{pass, newPass}, "late", func(d string) []string { return []string{"passwd", "-dir", d} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := initStore(t)
			before := storeBytes(t, dir)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := fakeEnv()
			calls := 0
			f.readSecret = func(ctx context.Context, prompt string) (string, error) {
				calls++
				if calls <= len(tc.answers) {
					return tc.answers[calls-1], nil
				}
				switch tc.mode {
				case "ctx":
					cancel()
					return "", ctx.Err()
				case "late":
					cancel()
					if calls == 1 {
						return pass, nil
					}
					return newPass, nil
				}
				return "", fmt.Errorf("tty: %w", context.Canceled)
			}
			if got := run(ctx, tc.args(dir), f.env); got != 1 {
				t.Fatalf("exit %d, want 1; stderr %q", got, f.errb)
			}
			if f.errb.String() != "credenza: interrupted\n" {
				t.Fatalf("stderr %q", f.errb)
			}
			if calls != len(tc.answers)+1 {
				t.Fatalf("readSecret called %d times, want %d", calls, len(tc.answers)+1)
			}
			if !bytes.Equal(before, storeBytes(t, dir)) {
				t.Fatal("store.enc changed")
			}
		})
	}
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("init at repeat, late %v", late), func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := fakeEnv()
			calls := 0
			f.readSecret = func(ctx context.Context, prompt string) (string, error) {
				calls++
				if calls == 1 {
					return pass, nil
				}
				if late {
					cancel()
					return pass, nil
				}
				return "", context.Canceled
			}
			if got := run(ctx, []string{"init", "-dir", dir}, f.env); got != 1 || f.errb.String() != "credenza: interrupted\n" {
				t.Fatalf("exit %d, stderr %q", got, f.errb)
			}
			if _, err := os.Stat(filepath.Join(dir, "store.enc")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("store.enc created: %v", err)
			}
		})
	}
}

func TestStoreEditsTakeLock(t *testing.T) {
	dir := initStore(t)
	path := filepath.Join(dir, "store.enc")
	before := storeBytes(t, dir)
	edits := [][]string{
		{"ca", "init", "-dir", dir, "-unconstrained"},
		{"passwd", "-dir", dir},
		{"init", "-dir", dir},
	}
	t.Run("busy", func(t *testing.T) {
		unlock, err := store.Lock(path)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		for _, args := range edits[:2] {
			f := credenza(t, 1, []string{pass, canary}, args...)
			if !strings.Contains(f.errb.String(), "locked") || len(f.prompts) != 0 {
				t.Fatalf("%v: stderr %q, prompts %v", args, f.errb, f.prompts)
			}
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatal("store.enc changed")
		}
	})
	t.Run("held at every prompt", func(t *testing.T) {
		os.Remove(path) // init needs a missing store
		for _, args := range append(edits[2:], edits[:2]...) {
			f := fakeEnv()
			answers := map[string][]string{
				"init":   {pass, pass},
				"ca":     {pass},
				"passwd": {pass, newPass, newPass},
			}[args[0]]
			f.readSecret = func(ctx context.Context, prompt string) (string, error) {
				if unlock, err := store.Lock(path); err == nil {
					unlock()
					t.Errorf("%v: store not locked at prompt %q", args, prompt)
				}
				a := answers[0]
				answers = answers[1:]
				return a, nil
			}
			if got := f.run(t, args...); got != 0 {
				t.Fatalf("%v: exit %d, stderr %q", args, got, f.errb)
			}
			if args[0] == "passwd" {
				credenza(t, 0, []string{newPass, pass, pass}, "passwd", "-dir", dir)
			}
		}
	})
}

func TestCACertWithoutCA(t *testing.T) {
	dir := initStore(t)
	f := credenza(t, 1, []string{pass}, "ca-cert", "-dir", dir)
	if !strings.Contains(f.errb.String(), "no CA") || f.out.Len() != 0 {
		t.Fatalf("stdout %q, stderr %q", f.out, f.errb)
	}
}

func TestWrongPassphrase(t *testing.T) {
	dir := initStore(t)
	f := credenza(t, 1, []string{"not the passphrase"}, "ca-cert", "-dir", dir)
	if f.errb.String() != "credenza: wrong passphrase or corrupted store\n" {
		t.Fatalf("stderr %q", f.errb)
	}
}

func TestPasswd(t *testing.T) {
	dir := initStore(t)
	before := storeBytes(t, dir)
	for _, tc := range []struct {
		answers []string
		errText string
	}{
		{[]string{"not the passphrase", newPass, newPass}, "wrong passphrase"},
		{[]string{pass, "short", "short"}, "at least 12"},
		{[]string{pass, newPass, "something else here"}, "do not match"},
	} {
		f := credenza(t, 1, tc.answers, "passwd", "-dir", dir)
		if !strings.Contains(f.errb.String(), tc.errText) {
			t.Fatalf("%v: stderr %q", tc.answers, f.errb)
		}
		if !bytes.Equal(before, storeBytes(t, dir)) {
			t.Fatalf("%v: store.enc changed", tc.answers)
		}
	}

	f := credenza(t, 0, []string{pass, newPass, newPass}, "passwd", "-dir", dir)
	if f.errb.String() != "credenza: passphrase changed\n" {
		t.Fatalf("stderr %q", f.errb)
	}
	path := filepath.Join(dir, "store.enc")
	if _, err := store.Load(path, pass); !errors.Is(err, store.ErrWrongPassphrase) {
		t.Fatalf("old passphrase: %v", err)
	}
	if _, err := store.Load(path, newPass); err != nil {
		t.Fatalf("new passphrase: %v", err)
	}
}

func TestVersion(t *testing.T) {
	f := credenza(t, 0, nil, "version")
	if f.out.String() != version+"\n" || f.errb.Len() != 0 {
		t.Fatalf("stdout %q, stderr %q", f.out, f.errb)
	}
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"-help"}, {"--help"}, {"secret", "add", "-h"}, {"ca", "init", "-h"}} {
		f := fakeEnv()
		if got := f.run(t, args...); got != 0 {
			t.Fatalf("%v: exit %d, want 0", args, got)
		}
		assertOneLine(t, f.errb.String())
		if !strings.HasPrefix(f.errb.String(), "usage: credenza") {
			t.Fatalf("%v: stderr %q", args, f.errb)
		}
	}
}

func TestUsageDoesNotEchoOperands(t *testing.T) {
	for _, args := range [][]string{
		{"EXAMPLE-PASTED"},
		{"secret", "EXAMPLE-PASTED"},
		{"ca", "EXAMPLE-PASTED"},
		{"serve", "EXAMPLE-PASTED"},
		{"secret", "add", "-EXAMPLE-PASTED", "example-app"},
		{"secret", "list", "EXAMPLE-PASTED"},
	} {
		f := credenza(t, 2, nil, args...)
		if strings.Contains(f.errb.String(), "PASTED") {
			t.Fatalf("%v: operand echoed in stderr %q", args, f.errb)
		}
	}
}

func TestFlagAfterName(t *testing.T) {
	dir := initStore(t)
	f := credenza(t, 2, nil, "secret", "add", "-dir", dir, "example-app", "-replace")
	if !strings.Contains(f.errb.String(), "flags go before") {
		t.Fatalf("stderr %q", f.errb)
	}
}

func TestInitMissingDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "absent")
	f := credenza(t, 1, []string{pass, pass}, "init", "-dir", dir)
	if !strings.Contains(f.errb.String(), "is its filesystem mounted?") || len(f.prompts) != 0 {
		t.Fatalf("stderr %q, prompts %v", f.errb, f.prompts)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dir created: %v", err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"frob"},
		{"secret"},
		{"secret", "add"},
		{"secret", "add", "a", "b"},
		{"secret", "frob"},
		{"secret", "list", "extra"},
		{"secret", "add", "-nope", "example-app"},
		{"secret", "add", "example-app"},
		{"secret", "add", "-host", "api.example.com", "-header", "Cookie", "example-app"},
		{"secret", "rm"},
		{"secret", "status", "extra"},
		{"profile"},
		{"profile", "frob"},
		{"profile", "list", "extra"},
		{"scope"},
		{"scope", "frob"},
		{"scope", "set"},
		{"scope", "show"},
		{"scope", "list", "extra"},
		{"client"},
		{"client", "frob"},
		{"client", "approve", "laptop"},
		{"client", "rekey", "laptop"},
		{"client", "set", "-from", "not-a-prefix", "laptop"},
		{"client", "pending", "extra"},
		{"ca", "add-domain"},
		{"ca"},
		{"ca", "frob"},
		{"policy"},
		{"ssh-command"},
		{"ssh-admin"},
		{"init", "extra"},
		{"passwd", "extra"},
		{"ca-cert", "extra"},
		{"version", "extra"},
	} {
		f := fakeEnv(pass, pass)
		if got := f.run(t, args...); got != 2 {
			t.Fatalf("%v: exit %d, want 2; stderr %q", args, got, f.errb)
		}
		assertOneLine(t, f.errb.String())
		if !strings.HasPrefix(f.errb.String(), "credenza: ") || !strings.Contains(f.errb.String(), "usage: credenza") {
			t.Fatalf("%v: stderr %q has no usage", args, f.errb)
		}
		if len(f.prompts) != 0 || f.out.Len() != 0 {
			t.Fatalf("%v: prompts %v, stdout %q", args, f.prompts, f.out)
		}
	}
}

// pipeValue is a secret value as a pipe gives it, with the final newline
// a file or echo adds.
const pipeValue = "EXAMPLE-NOT-A-SECRET"

// credenzaIn runs one command with stdin as its standard input (not a
// terminal) and fails the test on a code other than want.
func credenzaIn(t *testing.T, want int, stdin string, args ...string) *fakeIO {
	t.Helper()
	f := fakeEnv()
	f.stdin = strings.NewReader(stdin)
	if got := f.run(t, args...); got != want {
		t.Fatalf("%v: exit %d, want %d; stderr %q", args, got, want, f.errb)
	}
	return f
}

// storedSecrets returns the secrets in the store on disk.
func storedSecrets(t *testing.T, dir string) map[string]store.Secret {
	t.Helper()
	d, err := store.Load(filepath.Join(dir, "store.enc"), pass)
	if err != nil {
		t.Fatal(err)
	}
	return d.Secrets
}

// TestSecretAddNeedsServe: every owner verb needs a running serve and
// says so, before it reads a value. A socket file left by a serve that
// died is not a running serve.
func TestSecretAddNeedsServe(t *testing.T) {
	dir := setupDir(t)
	runDir := filepath.Join(dir, "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(runDir, "admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	before := storeBytes(t, dir)
	for _, args := range [][]string{
		{"secret", "add", "-dir", dir, "-host", "api.example.com", "example-token"},
		{"secret", "rm", "-dir", dir, "example-token"},
		{"secret", "list", "-dir", dir},
		{"secret", "status", "-dir", dir},
		{"secret", "add", "-dir", dir, "-import", "codex-auth", "-host", "api.example.com", "codex"},
		{"profile", "add", "-dir", dir, "example-oauth"},
		{"profile", "rm", "-dir", dir, "example-oauth"},
		{"profile", "list", "-dir", dir},
		{"profile", "show", "-dir", dir, "example-oauth"},
		{"scope", "set", "-dir", dir, "laptop-dev"},
		{"scope", "rm", "-dir", dir, "laptop-dev"},
		{"scope", "list", "-dir", dir},
		{"scope", "show", "-dir", dir, "laptop-dev"},
		{"client", "pending", "-dir", dir},
		{"client", "list", "-dir", dir},
		{"client", "rm", "-dir", dir, "laptop"},
		{"client", "set", "-dir", dir, "-max-conns", "4", "laptop"},
		{"client", "approve", "-dir", dir, "laptop", "AAAA-BBBB-CCCC-DDDD"},
		{"client", "rekey", "-dir", dir, "laptop", "AAAA-BBBB-CCCC-DDDD"},
		{"ca", "add-domain", "-dir", dir, "example.org"},
	} {
		f := credenzaIn(t, 1, pipeValue+"\n", args...)
		want := "credenza: credenza is not running on " + dir + "; start credenza serve\n"
		if got := f.errb.String(); got != want {
			t.Fatalf("%v: stderr %q, want %q", args, got, want)
		}
		if len(f.prompts) != 0 || f.out.Len() != 0 {
			t.Fatalf("%v: prompts %q, stdout %q", args, f.prompts, f.out)
		}
	}
	if !bytes.Equal(before, storeBytes(t, dir)) {
		t.Fatal("store.enc changed")
	}
}

func TestSecretAddHostOutsideCA(t *testing.T) {
	dir := setupDir(t)
	startServe(t, dir)
	f := credenzaIn(t, 1, pipeValue+"\n", "secret", "add", "-dir", dir, "-host", "api.example.com,api.example.org", "example-token")
	want := "credenza: host api.example.org is not covered by the CA; run: credenza ca add-domain api.example.org\n"
	if got := f.errb.String(); got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
	if len(storedSecrets(t, dir)) != 0 {
		t.Fatal("secret saved")
	}
}

func TestSecretAddValueFromPipe(t *testing.T) {
	dir := setupDir(t)
	startServe(t, dir)
	f := credenzaIn(t, 0, pipeValue+"\n", "secret", "add", "-dir", dir,
		"-host", "api.example.com", "-header", "X-Api-Key", "-deny-path", "/admin/,/billing/", "example-token")
	if got := f.errb.String(); got != "credenza: secret example-token saved\n" {
		t.Fatalf("stderr %q", got)
	}
	if len(f.prompts) != 0 {
		t.Fatalf("prompted %q with a pipe", f.prompts)
	}
	sec := storedSecrets(t, dir)["example-token"]
	if sec.Value != pipeValue {
		t.Fatal("stored value is not the piped value without its final newline")
	}
	if !slices.Equal(sec.Hosts, []string{"api.example.com"}) || sec.Header != "X-Api-Key" || !slices.Equal(sec.DenyPaths, []string{"/admin/", "/billing/"}) {
		t.Fatalf("binding %+v", sec.Binding)
	}
	if strings.Contains(f.out.String()+f.errb.String(), pipeValue) {
		t.Fatal("value in the output")
	}

	t.Run("CRLF line ending", func(t *testing.T) {
		credenzaIn(t, 0, pipeValue+"\r\n", "secret", "add", "-dir", dir, "-replace", "-host", "api.example.com", "example-token")
		if got := storedSecrets(t, dir)["example-token"]; got.Value != pipeValue {
			t.Fatal("stored value is not the piped value without its final CRLF")
		}
	})
	t.Run("standard input is /dev/null", func(t *testing.T) {
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		defer devNull.Close()
		f := fakeEnv(canary)
		f.stdin = devNull
		f.stdinTerminal = isTerminal(devNull)
		if got := f.run(t, "secret", "add", "-dir", dir, "-host", "api.example.com", "null-token"); got != 1 || f.errb.String() != "credenza: secret value is empty\n" {
			t.Fatalf("exit %d, stderr %q", got, f.errb)
		}
		if len(f.prompts) != 0 {
			t.Fatalf("prompted %q with /dev/null", f.prompts)
		}
	})
	t.Run("exists without -replace", func(t *testing.T) {
		f := credenzaIn(t, 1, canary, "secret", "add", "-dir", dir, "-host", "api.example.com", "example-token")
		if !strings.Contains(f.errb.String(), "exists") {
			t.Fatalf("stderr %q", f.errb)
		}
	})
	t.Run("replace from a terminal", func(t *testing.T) {
		f := fakeEnv(canary)
		f.stdinTerminal = true
		if got := f.run(t, "secret", "add", "-dir", dir, "-replace", "-host", "api.example.com", "example-token"); got != 0 {
			t.Fatalf("exit %d, stderr %q", got, f.errb)
		}
		if !slices.Equal(f.prompts, []string{"secret value: "}) {
			t.Fatalf("prompts %q", f.prompts)
		}
		if got := storedSecrets(t, dir)["example-token"]; got.Value != canary || got.Header != "Authorization" {
			t.Fatalf("replace stored header %q, value changed %v", got.Header, got.Value == canary)
		}
	})
	t.Run("bad values", func(t *testing.T) {
		before := storeBytes(t, dir)
		for _, v := range []string{"", "\n", "EXAMPLE_a\nb", "EXAMPLE_a\n\n", "EXAMPLE_a\x00b", " EXAMPLE_a", "EXAMPLE_a\xffb", strings.Repeat("x", 64<<10+1)} {
			f := credenzaIn(t, 1, v, "secret", "add", "-dir", dir, "-replace", "-host", "api.example.com", "example-token")
			assertOneLine(t, f.errb.String())
			if strings.Contains(f.errb.String(), "EXAMPLE_a") {
				t.Fatalf("value echoed in stderr %q", f.errb)
			}
			if !bytes.Equal(before, storeBytes(t, dir)) {
				t.Fatal("store.enc changed")
			}
		}
	})
	t.Run("interrupted at the value", func(t *testing.T) {
		f := fakeEnv()
		f.stdinTerminal = true
		f.readSecret = func(context.Context, string) (string, error) { return "", fmt.Errorf("tty: %w", context.Canceled) }
		if got := f.run(t, "secret", "add", "-dir", dir, "-host", "api.example.com", "other-token"); got != 1 || f.errb.String() != "credenza: interrupted\n" {
			t.Fatalf("exit %d, stderr %q", got, f.errb)
		}
		if _, ok := storedSecrets(t, dir)["other-token"]; ok {
			t.Fatal("secret saved")
		}
	})
	t.Run("rm", func(t *testing.T) {
		f := credenzaIn(t, 0, "", "secret", "rm", "-dir", dir, "example-token")
		if got := f.errb.String(); got != "credenza: secret example-token removed\n" {
			t.Fatalf("stderr %q", got)
		}
		if len(storedSecrets(t, dir)) != 0 {
			t.Fatal("secret still stored")
		}
		f = credenzaIn(t, 1, "", "secret", "rm", "-dir", dir, "example-token")
		if !strings.Contains(f.errb.String(), "not found") {
			t.Fatalf("stderr %q", f.errb)
		}
	})
}

func TestSecretListNoValues(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.renewableSetup(t)
	credenzaIn(t, 0, canary+"\n", "secret", "add", "-dir", dir, "-host", "api.example.com,example.com", "example-token")
	f := credenzaIn(t, 0, "", "secret", "list", "-dir", dir)
	out := f.out.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("stdout %q, want a header and two secrets", out)
	}
	for i, want := range [][]string{
		{"NAME", "TYPE", "PROFILE", "HOSTS", "HEADER", "META"},
		{"example-oauth", "refresh", "example-oauth", "api.example.com", "Authorization", "-"},
		{"example-token", "static", "-", "api.example.com,example.com", "Authorization", "-"},
	} {
		if got := strings.Fields(lines[i]); !slices.Equal(got, want) {
			t.Fatalf("line %d %q, want %q", i, got, want)
		}
	}
	if strings.Contains(out+f.errb.String(), canary) || strings.Contains(out, refreshFirst) {
		t.Fatal("secret value in the list")
	}
}

func TestScopeSetFromStdin(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	raw := string(encodeBody(t, exampleScope))
	f := credenzaIn(t, 0, raw, "scope", "set", "-dir", dir, "pool/laptop-dev")
	if got := f.errb.String(); got != "credenza: scope pool/laptop-dev saved\n" {
		t.Fatalf("stderr %q", got)
	}
	if got := credenzaIn(t, 0, "", "scope", "list", "-dir", dir).out.String(); got != "pool/laptop-dev\n" {
		t.Fatalf("list %q", got)
	}
	show := credenzaIn(t, 0, "", "scope", "show", "-dir", dir, "pool/laptop-dev").out.String()
	var got struct {
		Grants []struct {
			Env    string `json:"env"`
			Secret string `json:"secret"`
		} `json:"grants"`
	}
	if err := json.Unmarshal([]byte(show), &got); err != nil {
		t.Fatalf("show %q: %v", show, err)
	}
	if len(got.Grants) != 1 || got.Grants[0].Env != "EXAMPLE_TOKEN" || got.Grants[0].Secret != "example-token" {
		t.Fatalf("show %q", show)
	}
	if strings.Contains(show, staticValue) {
		t.Fatal("secret value in scope show")
	}

	f = credenzaIn(t, 1, `{"grants":[{"env":"EXAMPLE_TOKEN","secret":"absent"}]}`, "scope", "set", "-dir", dir, "other")
	assertOneLine(t, f.errb.String())
	f = credenzaIn(t, 1, "", "scope", "show", "-dir", dir, "other")
	if got := f.errb.String(); got != "credenza: scope other not found\n" {
		t.Fatalf("show missing: stderr %q", got)
	}
	f = credenzaIn(t, 0, "", "scope", "rm", "-dir", dir, "pool/laptop-dev")
	if got := f.errb.String(); got != "credenza: scope pool/laptop-dev removed\n" {
		t.Fatalf("rm stderr %q", got)
	}
	if got := credenzaIn(t, 0, "", "scope", "list", "-dir", dir).out.String(); got != "" {
		t.Fatalf("list after rm %q", got)
	}
}

// TestScopeBreakGlass: a scope under a client's scope prefix is that
// client's; the owner changes or removes it only with -break-glass.
func TestScopeBreakGlass(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	s.enroll(t, "backend", map[string]any{
		"perms": []string{"scopes", "hosts"}, "scope_prefix": "pool/", "scope_secrets": []string{"example-token"}, "host_prefix": "pool-",
	})
	raw := string(encodeBody(t, exampleScope))
	f := credenzaIn(t, 1, raw, "scope", "set", "-dir", dir, "pool/x")
	if got := f.errb.String(); !strings.Contains(got, "break-glass") {
		t.Fatalf("scope set inside a managed prefix: stderr %q, want a break-glass hint", got)
	}
	assertOneLine(t, f.errb.String())
	f = credenzaIn(t, 0, raw, "scope", "set", "-dir", dir, "-break-glass", "pool/x")
	if got := f.errb.String(); got != "credenza: scope pool/x saved\n" {
		t.Fatalf("scope set -break-glass: stderr %q", got)
	}
	if f := credenzaIn(t, 1, "", "scope", "rm", "-dir", dir, "pool/x"); !strings.Contains(f.errb.String(), "break-glass") {
		t.Fatalf("scope rm inside a managed prefix: stderr %q", f.errb.String())
	}
	f = credenzaIn(t, 0, "", "scope", "rm", "-dir", dir, "-break-glass", "pool/x")
	if got := f.errb.String(); got != "credenza: scope pool/x removed\n" {
		t.Fatalf("scope rm -break-glass: stderr %q", got)
	}
}

// TestPasswdRefusedWhileServing: passwd and ca init would change the store
// under a running serve; both refuse before any prompt.
func TestPasswdRefusedWhileServing(t *testing.T) {
	dir := setupDir(t)
	startServe(t, dir)
	before := storeBytes(t, dir)
	for _, args := range [][]string{
		{"passwd", "-dir", dir},
		{"ca", "init", "-dir", dir, "-force", "-domains", "example.org"},
	} {
		f := credenza(t, 1, []string{pass, newPass, newPass}, args...)
		if len(f.prompts) != 0 {
			t.Fatalf("%v: prompted %q", args, f.prompts)
		}
		if got, want := f.errb.String(), "credenza: credenza serve is running on "+dir+"; stop it to edit the store offline\n"; got != want {
			t.Fatalf("%v: stderr %q, want %q", args, got, want)
		}
	}
	if !bytes.Equal(before, storeBytes(t, dir)) {
		t.Fatal("refused edit changed store.enc")
	}
}

func TestCAAddDomainLive(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	credenzaIn(t, 1, pipeValue+"\n", "secret", "add", "-dir", dir, "-host", "api.example.org", "example-token")
	f := credenzaIn(t, 0, "", "ca", "add-domain", "-dir", dir, "example.org")
	if got := f.errb.String(); got != "credenza: CA domain example.org added; clients get the new CA with credenza ca-cert\n" {
		t.Fatalf("stderr %q", got)
	}
	credenzaIn(t, 0, pipeValue+"\n", "secret", "add", "-dir", dir, "-host", "api.example.org", "example-token")
	if _, ok := storedSecrets(t, dir)["example-token"]; !ok {
		t.Fatal("secret not saved after add-domain")
	}
	// ca-cert while serve runs answers the live CA, without a passphrase.
	out := credenza(t, 0, nil, "ca-cert", "-dir", dir).out.String()
	if got := parseCert(t, out).PermittedDNSDomains; !slices.Equal(got, []string{"example.com", "example.org"}) {
		t.Fatalf("PermittedDNSDomains %v", got)
	}
	if out != string(s.caPEM(t)) {
		t.Fatal("ca-cert differs from the live CA")
	}
	f = credenzaIn(t, 1, "", "ca", "add-domain", "-dir", dir, "Bad Domain")
	assertOneLine(t, f.errb.String())
}

// TestOwnerVerbStoreLocked: a store held by another credenza process is
// the admin socket's fixed retry message, and exit 1.
func TestOwnerVerbStoreLocked(t *testing.T) {
	dir := setupDir(t)
	startServe(t, dir)
	unlock, err := store.Lock(filepath.Join(dir, "store.enc"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	f := credenzaIn(t, 1, pipeValue+"\n", "secret", "add", "-dir", dir, "-host", "api.example.com", "example-token")
	if got := f.errb.String(); got != "credenza: store is locked by another credenza process; retry\n" {
		t.Fatalf("stderr %q", got)
	}
}

// TestServeHoldsLockWhileUnlocking: serve takes the store lock before it
// reads the passphrase and loads the store, so an offline writer cannot
// change the store between serve's load and its listeners.
func TestServeHoldsLockWhileUnlocking(t *testing.T) {
	dir := setupDir(t)
	path := filepath.Join(dir, "store.enc")
	sio := newServeIO(pass, time.Now)
	sio.readSecret = func(ctx context.Context, prompt string) (string, error) {
		if unlock, err := store.Lock(path); err == nil {
			unlock()
			t.Errorf("store not locked at serve's prompt %q", prompt)
		}
		f := credenza(t, 1, []string{pass, newPass, newPass}, "passwd", "-dir", dir)
		if !strings.Contains(f.errb.String(), "locked") || len(f.prompts) != 0 {
			t.Errorf("passwd during serve's prompt: stderr %q, prompts %q", f.errb, f.prompts)
		}
		return pass, nil
	}
	launch(t, dir, sio)
	// Once serve listens, the lock is free for the admin API's saves.
	credenzaIn(t, 0, pipeValue+"\n", "secret", "add", "-dir", dir, "-host", "api.example.com", "example-token")
}

// TestScopeSetOnLeasedRevision: a scope with a live lease is a revision
// in use. scope set with other content and scope rm refuse it with an
// explanation and leave it as it is; the same content passes.
func TestScopeSetOnLeasedRevision(t *testing.T) {
	dir := setupDir(t)
	s := startServe(t, dir)
	s.ownerSetup(t)
	laptop := s.enroll(t, "laptop", map[string]any{"perms": []string{"mint", "proxy"}, "mint": []string{"laptop-dev"}, "default_scope": "laptop-dev"})
	laptop.lease(t, "laptop-dev")
	before := credenzaIn(t, 0, "", "scope", "show", "-dir", dir, "laptop-dev").out.String()

	same := string(encodeBody(t, exampleScope))
	if f := credenzaIn(t, 0, same, "scope", "set", "-dir", dir, "laptop-dev"); f.errb.String() != "credenza: scope laptop-dev saved\n" {
		t.Fatalf("scope set with the same content: stderr %q", f.errb.String())
	}
	changed := map[string]any{"grants": []map[string]any{{
		"env": "EXAMPLE_TOKEN", "secret": "example-token", "ttl": "1h",
		"allow": []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/v2/"}}},
	}}}
	for _, args := range [][]string{
		{"scope", "set", "-dir", dir, "laptop-dev"},
		{"scope", "set", "-dir", dir, "-break-glass", "laptop-dev"},
		{"scope", "rm", "-dir", dir, "laptop-dev"},
	} {
		f := credenzaIn(t, 1, string(encodeBody(t, changed)), args...)
		got := f.errb.String()
		assertOneLine(t, got)
		if !strings.Contains(got, "live leases") || !strings.Contains(got, "new name") {
			t.Fatalf("%v: stderr %q, want the live leases explanation", args, got)
		}
	}
	if after := credenzaIn(t, 0, "", "scope", "show", "-dir", dir, "laptop-dev").out.String(); after != before {
		t.Fatalf("the leased scope changed:\n%s\nwant\n%s", after, before)
	}
}
