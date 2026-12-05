// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dantoac/credenza/internal/apiclient"
)

// The child that credenza run launches in these tests is the test binary
// itself, in TestHelperProcess. Its behavior comes from the environment,
// which run passes on.
const (
	helperMode   = "CRZ_RUN_HELPER" // env, exit7, wait-signal or wait-file
	helperReport = "CRZ_RUN_REPORT" // file where the child writes what it saw
	helperGo     = "CRZ_RUN_GO"     // file wait-file waits for
	helperMain   = "CRZ_RUN_MAIN"   // "1": this process is credenza itself
)

// childArgv is the command credenza run launches: the helper process.
func childArgv() []string {
	return []string{os.Args[0], "-test.run=^TestHelperProcess$"}
}

// childReport is what the helper writes to $CRZ_RUN_REPORT: its whole
// environment, the CA files run wrote, the mode of their directory and
// the signal it got.
type childReport struct {
	Env     map[string]string `json:"env"`
	CA      string            `json:"ca"`
	Bundle  string            `json:"bundle"`
	DirMode string            `json:"dir_mode"`
	Signal  string            `json:"signal"`
}

// TestHelperProcess is not a test: it is the child of credenza run, or
// credenza itself, when the environment asks for it.
func TestHelperProcess(t *testing.T) {
	if os.Getenv(helperMain) == "1" {
		os.Unsetenv(helperMain)
		i := slices.Index(os.Args, "--")
		os.Args = append([]string{"credenza"}, os.Args[i+1:]...)
		main()
		return
	}
	mode := os.Getenv(helperMode)
	if mode == "" {
		return
	}
	rep := childReport{Env: map[string]string{}}
	var names []string
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		rep.Env[k] = v
		names = append(names, k)
	}
	if ca := os.Getenv("NODE_EXTRA_CA_CERTS"); ca != "" {
		b, _ := os.ReadFile(ca)
		rep.CA = string(b)
		b, _ = os.ReadFile(filepath.Join(filepath.Dir(ca), "bundle.pem"))
		rep.Bundle = string(b)
		if fi, err := os.Stat(filepath.Dir(ca)); err == nil {
			rep.DirMode = strconv.FormatUint(uint64(fi.Mode().Perm()), 8)
		}
	}
	write := func() {
		raw, _ := json.Marshal(rep)
		os.WriteFile(os.Getenv(helperReport)+".tmp", raw, 0o600)
		os.Rename(os.Getenv(helperReport)+".tmp", os.Getenv(helperReport))
	}
	// Names only: values may be secrets.
	slices.Sort(names)
	os.Stdout.WriteString(strings.Join(names, "\n") + "\n")
	switch mode {
	case "env":
		write()
		os.Exit(0)
	case "exit7":
		write()
		os.Exit(7)
	case "wait-file":
		write()
		tick := time.NewTicker(5 * time.Millisecond)
		for range tick.C {
			if _, err := os.Stat(os.Getenv(helperGo)); err == nil {
				os.Exit(0)
			}
		}
	case "wait-signal":
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGTERM)
		write()
		s := <-sigs
		rep.Signal = s.String()
		write()
		// Die by the signal, as a program without a handler would.
		signal.Reset(syscall.SIGTERM)
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {}
	}
	os.Exit(3)
}

// runFixture is a serve with the scope laptop-dev and an enrolled client
// laptop whose configuration is saved at path.
type runFixture struct {
	s       *served
	cfg     *apiclient.Config
	path    string
	report  string // the helper's report file
	tmp     string // TMPDIR for run
	home    string // HOME for run
	caPEM   string
	api     *apiclient.Client
	argvRun []string // run's arguments up to the child command
}

// runScope is exampleScope with an unset name and a local login.
var runScope = map[string]any{"grants": []map[string]any{{
	"env": "EXAMPLE_TOKEN", "secret": "example-token", "ttl": "1h",
	"allow":       []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/v1/"}}},
	"unset":       []string{"ANTHROPIC_API_KEY"},
	"local_login": []string{"~/.config/example/login.json"},
}}}

func newRunFixture(t *testing.T) *runFixture {
	t.Helper()
	s := startServe(t, setupDir(t))
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	s.adminOK(t, "PUT", "/v1/admin/scopes/laptop-dev", runScope)
	c := s.enroll(t, "laptop", laptopSpec)
	_, port, _ := net.SplitHostPort(s.proxyAddr)
	p, _ := strconv.Atoi(port)
	cfg := &apiclient.Config{
		URL: "https://" + s.apiAddr, ServerKey: base64.StdEncoding.EncodeToString(c.serverPub),
		Name: "laptop", Key: base64.StdEncoding.EncodeToString(c.key.Seed()),
		ProxySecret: c.proxySecret, ProxyPort: p, UnlockHint: "credenza serve",
	}
	f := &runFixture{s: s, cfg: cfg, path: filepath.Join(privateDir(t), "client.json"), caPEM: string(s.caPEM(t))}
	if err := cfg.Save(f.path); err != nil {
		t.Fatal(err)
	}
	api, err := apiclient.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.api = api
	work := t.TempDir()
	f.report = filepath.Join(work, "report.json")
	f.tmp = filepath.Join(work, "tmp")
	f.home = filepath.Join(work, "home")
	for _, d := range []string{f.tmp, f.home} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Set after serve started: its admin socket lives under TMPDIR.
	t.Setenv("TMPDIR", f.tmp)
	t.Setenv("HOME", f.home)
	t.Setenv(helperReport, f.report)
	f.argvRun = []string{"run", "-config", f.path, "--"}
	return f
}

// run runs credenza run in this process with the helper in mode.
func (f *runFixture) run(t *testing.T, mode string) (code int, io *serveIO) {
	t.Helper()
	t.Setenv(helperMode, mode)
	io = newServeIO("", time.Now)
	code = run(context.Background(), append(slices.Clone(f.argvRun), childArgv()...), io.env)
	return code, io
}

func (f *runFixture) readReport(t *testing.T) childReport {
	t.Helper()
	var rep childReport
	if err := json.Unmarshal([]byte(readFile(t, f.report)), &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// leases lists the client's leases.
func (f *runFixture) leases(t *testing.T) []json.RawMessage {
	t.Helper()
	var out []json.RawMessage
	if err := f.api.Do(context.Background(), "GET", "/v1/leases", nil, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// assertEmptyDir fails unless dir exists and is empty.
func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("%s holds %v", dir, entries)
	}
}

func TestRunEnvApplied(t *testing.T) {
	f := newRunFixture(t)
	t.Setenv("ANTHROPIC_API_KEY", "EXAMPLE-NOT-A-SECRET-2")
	t.Setenv("HTTPS_PROXY", "http://192.0.2.1:3128")
	t.Setenv("http_proxy", "http://192.0.2.1:3128")
	t.Setenv("ALL_PROXY", "http://192.0.2.1:3128")
	t.Setenv("no_proxy", "example.com")
	login := filepath.Join(f.home, ".config", "example", "login.json")
	if err := os.MkdirAll(filepath.Dir(login), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(login, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, io := f.run(t, "env")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	names := strings.Split(io.out.String(), "\n")
	for _, want := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "NODE_EXTRA_CA_CERTS", "EXAMPLE_TOKEN"} {
		if !slices.Contains(names, want) {
			t.Errorf("the child does not see %s", want)
		}
	}
	for _, gone := range []string{"ANTHROPIC_API_KEY", "http_proxy", "HTTP_PROXY", "ALL_PROXY", "all_proxy", "no_proxy"} {
		if slices.Contains(names, gone) {
			t.Errorf("the child sees %s", gone)
		}
	}
	env := f.readReport(t).Env
	if env["HTTPS_PROXY"] == "http://192.0.2.1:3128" || env["NO_PROXY"] != "localhost,127.0.0.1,::1" {
		t.Errorf("HTTPS_PROXY kept or NO_PROXY %q", env["NO_PROXY"])
	}
	if !strings.HasPrefix(env["EXAMPLE_TOKEN"], "crz_") {
		t.Errorf("EXAMPLE_TOKEN is not a token")
	}
	want := "credenza: note: " + login + " holds a local login; an agent started without credenza run would use it\n"
	if io.errb.String() != want {
		t.Fatalf("stderr %q, want %q", io.errb, want)
	}
}

func TestRunRevokesOnExit(t *testing.T) {
	f := newRunFixture(t)
	if code, io := f.run(t, "env"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	if f.readReport(t).Env["EXAMPLE_TOKEN"] == "" {
		t.Fatal("the child got no token")
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the exit: %s", l)
	}
	assertEmptyDir(t, f.tmp)
}

func TestRunRevokesOnSignal(t *testing.T) {
	f := newRunFixture(t)
	args := append([]string{"-test.run=^TestHelperProcess$", "--"}, f.argvRun...)
	cmd := exec.Command(os.Args[0], append(args, childArgv()...)...)
	cmd.Env = append(os.Environ(), helperMain+"=1", helperMode+"=wait-signal")
	errb := &lockedBuffer{}
	cmd.Stderr = errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	waitFor(t, "the child", func() bool {
		_, err := os.Stat(f.report)
		return err == nil
	})
	if l := f.leases(t); len(l) != 1 {
		t.Fatalf("leases while the child runs: %s", l)
	}
	dir := filepath.Dir(f.readReport(t).Env["NODE_EXTRA_CA_CERTS"])
	if filepath.Dir(dir) != f.tmp {
		t.Fatalf("temporary directory %s is not under %s", dir, f.tmp)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	err := cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 143 {
		t.Fatalf("run ended with %v, want exit 143; stderr %q", err, errb)
	}
	if got := f.readReport(t).Signal; got != syscall.SIGTERM.String() {
		t.Fatalf("the child got signal %q", got)
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the signal: %s", l)
	}
	assertNotExist(t, dir)
	assertEmptyDir(t, f.tmp)
}

func TestRunExitCodePropagated(t *testing.T) {
	f := newRunFixture(t)
	if code, io := f.run(t, "exit7"); code != 7 {
		t.Fatalf("exit %d, want 7; stderr %q", code, io.errb)
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the exit: %s", l)
	}
}

func TestRunLockedHint(t *testing.T) {
	// A port nobody listens on: the credenza is stopped or locked.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const hint = "start credenza on credenza-host"
	cfg := &apiclient.Config{
		URL: "https://" + addr, ServerKey: base64.StdEncoding.EncodeToString(pub),
		Name: "laptop", Key: base64.StdEncoding.EncodeToString(key.Seed()),
		ProxySecret: "EXAMPLE-NOT-A-SECRET-3", ProxyPort: 3128, UnlockHint: hint,
	}
	path := filepath.Join(privateDir(t), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "report.json")
	t.Setenv(helperReport, report)
	t.Setenv(helperMode, "env")
	io := newServeIO("", time.Now)
	code := run(context.Background(), append([]string{"run", "-config", path, "--"}, childArgv()...), io.env)
	if code != 1 || !strings.Contains(io.errb.String(), hint) || !strings.Contains(io.errb.String(), "does not answer") {
		t.Fatalf("exit %d, stderr %q", code, io.errb)
	}
	assertOneLine(t, io.errb.String())
	assertNotExist(t, report)
}

func TestRunNoSecretsOnOutput(t *testing.T) {
	f := newRunFixture(t)
	code, io := f.run(t, "env")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	env := f.readReport(t).Env
	out := io.out.String() + io.errb.String()
	for _, secret := range []string{env["EXAMPLE_TOKEN"], f.cfg.ProxySecret, url.UserPassword("laptop", f.cfg.ProxySecret).String(), env["HTTPS_PROXY"]} {
		if secret == "" || strings.Contains(out, secret) {
			t.Fatalf("output shows a secret, or the child lacks one")
		}
	}
}

func TestRunCAEnvPerClient(t *testing.T) {
	f := newRunFixture(t)
	if code, io := f.run(t, "env"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	rep := f.readReport(t)
	ca := rep.Env["NODE_EXTRA_CA_CERTS"]
	dir := filepath.Dir(ca)
	if filepath.Base(ca) != "ca.pem" || filepath.Dir(dir) != f.tmp || !strings.HasPrefix(filepath.Base(dir), "credenza-run-") {
		t.Fatalf("NODE_EXTRA_CA_CERTS = %s", ca)
	}
	bundle := filepath.Join(dir, "bundle.pem")
	for _, name := range []string{"SSL_CERT_FILE", "GIT_SSL_CAINFO", "CODEX_CA_CERTIFICATE"} {
		if rep.Env[name] != bundle {
			t.Errorf("%s = %q, want %s", name, rep.Env[name], bundle)
		}
	}
	if rep.DirMode != "700" {
		t.Errorf("temporary directory mode %s", rep.DirMode)
	}
	if rep.CA != f.caPEM {
		t.Errorf("ca.pem is not the credenza CA")
	}
	if !strings.HasSuffix(rep.Bundle, f.caPEM) {
		t.Errorf("bundle.pem does not end with the credenza CA")
	}
	assertNotExist(t, dir)
}

func TestRunProxyURLCarriesAuth(t *testing.T) {
	f := newRunFixture(t)
	if code, io := f.run(t, "env"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	env := f.readReport(t).Env
	if env["HTTPS_PROXY"] != env["https_proxy"] {
		t.Fatal("HTTPS_PROXY and https_proxy differ")
	}
	u, err := url.Parse(env["HTTPS_PROXY"])
	if err != nil {
		t.Fatal("HTTPS_PROXY is not a URL")
	}
	pw, _ := u.User.Password()
	// The proxy is serve's own listener: no forwarder on loopback.
	if u.Scheme != "http" || u.User.Username() != "laptop" || pw != f.cfg.ProxySecret || u.Host != f.s.proxyAddr || u.Path != "" {
		t.Fatalf("HTTPS_PROXY is not http://laptop:<proxy secret>@%s", f.s.proxyAddr)
	}
}

func TestRunRevokeFailureReported(t *testing.T) {
	f := newRunFixture(t)
	gofile := filepath.Join(t.TempDir(), "go")
	t.Setenv(helperGo, gofile)
	done := make(chan int, 1)
	var io *serveIO
	t.Setenv(helperMode, "wait-file")
	io = newServeIO("", time.Now)
	go func() {
		done <- run(context.Background(), append(slices.Clone(f.argvRun), childArgv()...), io.env)
	}()
	waitFor(t, "the child", func() bool {
		_, err := os.Stat(f.report)
		return err == nil
	})
	f.s.stop()
	if err := os.WriteFile(gofile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var code int
	select {
	case code = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("run did not end")
	}
	if code != 0 || !strings.Contains(io.errb.String(), "could not revoke lease") {
		t.Fatalf("exit %d, stderr %q", code, io.errb)
	}
	assertEmptyDir(t, f.tmp)
}

func TestRunUsage(t *testing.T) {
	for _, args := range [][]string{{"run"}, {"run", "-config"}, {"run", "-bogus", "--", "true"}, {"run", "-config", "x", "--"}} {
		credenza(t, 2, nil, args...)
	}
	f := credenza(t, 1, nil, "run", "-config", filepath.Join(t.TempDir(), "missing.json"), "--", "true")
	assertOneLine(t, f.errb.String())
}
