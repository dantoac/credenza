// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/apiclient"
	"github.com/dantoac/credenza/v4/internal/ca"
)

// The child that credenza run launches in these tests is the test binary
// itself, in TestHelperProcess. Its behavior comes from the environment,
// which run passes on.
const (
	helperMode      = "CRZ_RUN_HELPER"     // env, exit7, flow, wait-signal, wait-signal-group or wait-file
	helperReport    = "CRZ_RUN_REPORT"     // file where the child writes what it saw
	helperGo        = "CRZ_RUN_GO"         // file wait-file waits for
	helperMain      = "CRZ_RUN_MAIN"       // "1": this process is credenza itself
	helperFG        = "CRZ_RUN_FG"         // credenza itself: "1" in the terminal's foreground group, "0" not
	helperHangCA    = "CRZ_RUN_HANG_CA"    // credenza itself: a file the CA request creates, then it waits until it is cancelled
	helperHangLease = "CRZ_RUN_HANG_LEASE" // credenza itself: a file the lease request creates, then it waits until it is cancelled
	helperProbe     = "CRZ_FG_PROBE"       // "1": print what terminalForeground answers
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
	// What the child reads in $CODEX_HOME, when it is set.
	CodexConfig string `json:"codex_config"`
	CodexAuth   string `json:"codex_auth"`
	// The outcome of each request of the flow mode.
	Flow []flowStep `json:"flow"`
}

// TestHelperProcess is not a test: it is the child of credenza run, or
// credenza itself, when the environment asks for it.
func TestHelperProcess(t *testing.T) {
	if os.Getenv(helperProbe) == "1" {
		os.Stdout.WriteString("foreground=" + strconv.FormatBool(terminalForeground()) + "\n")
		os.Exit(0)
	}
	if os.Getenv(helperMain) == "1" {
		os.Unsetenv(helperMain)
		fg := os.Getenv(helperFG) == "1"
		os.Unsetenv(helperFG)
		inForeground = func() bool { return fg }
		if mark := os.Getenv(helperHangCA); mark != "" {
			os.Unsetenv(helperHangCA)
			fetchCA = func(ctx context.Context, _ *apiclient.Client) ([]byte, error) {
				os.WriteFile(mark, nil, 0o600)
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}
		if mark := os.Getenv(helperHangLease); mark != "" {
			os.Unsetenv(helperHangLease)
			askLease = func(ctx context.Context, _ *apiclient.Client, _ any, _ *mintedLease) error {
				os.WriteFile(mark, nil, 0o600)
				<-ctx.Done()
				return ctx.Err()
			}
		}
		i := slices.Index(os.Args, "--")
		os.Args = append([]string{"credenza"}, os.Args[i+1:]...)
		main()
		return
	}
	mode := os.Getenv(helperMode)
	if mode == "" {
		return
	}
	if mode == "wait-signal-group" {
		// Leave run's process group, as setsid or a job-control shell does.
		if err := syscall.Setpgid(0, 0); err != nil {
			os.Exit(4)
		}
		mode = "wait-signal"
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
	if ch := os.Getenv("CODEX_HOME"); ch != "" {
		b, _ := os.ReadFile(filepath.Join(ch, "config.toml"))
		rep.CodexConfig = string(b)
		b, _ = os.ReadFile(filepath.Join(ch, "auth.json"))
		rep.CodexAuth = string(b)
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
	case "flow":
		rep.Flow = childFlow()
		write()
		os.Exit(0)
	case "wait-file":
		write()
		tick := time.NewTicker(5 * time.Millisecond)
		for range tick.C {
			if _, err := os.Stat(os.Getenv(helperGo)); err == nil {
				os.Exit(0)
			}
		}
	case "wait-signal":
		caught := []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, caught...)
		write()
		s := <-sigs
		rep.Signal = s.String()
		write()
		if s == syscall.SIGQUIT {
			// Go's own SIGQUIT action exits 2 with a stack dump; exit as
			// a shell reports a process killed by it.
			os.Exit(128 + int(syscall.SIGQUIT))
		}
		// Die by the signal, as a program without a handler would.
		signal.Reset(caught...)
		syscall.Kill(os.Getpid(), s.(syscall.Signal))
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
	caPEM   string // GET /v1/ca: the credenza CA, then the proxy CA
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
	return newRunFixtureWith(t, laptopSpec, nil)
}

// newRunFixtureWith is newRunFixture with the client spec given and
// setup run on serve before the client is approved.
func newRunFixtureWith(t *testing.T, spec map[string]any, setup func(s *served)) *runFixture {
	t.Helper()
	s := startServe(t, setupDir(t))
	s.adminOK(t, "PUT", "/v1/admin/secrets/example-token", staticSecret)
	s.adminOK(t, "PUT", "/v1/admin/scopes/laptop-dev", runScope)
	if setup != nil {
		setup(s)
	}
	c := s.enroll(t, "laptop", spec)
	_, port, _ := net.SplitHostPort(s.proxyAddr)
	p, _ := strconv.Atoi(port)
	// The proxy needs a DNS name: serve's default -proxy-name, localhost.
	_, apiPort, _ := net.SplitHostPort(s.apiAddr)
	cfg := &apiclient.Config{
		URL: "https://" + net.JoinHostPort("localhost", apiPort), ServerKey: base64.StdEncoding.EncodeToString(c.serverPub),
		Name: "laptop", Key: base64.StdEncoding.EncodeToString(c.key.Seed()),
		ProxySecret: c.proxySecret, ProxyPort: p, UnlockHint: "credenza serve",
	}
	f := &runFixture{s: s, cfg: cfg, path: filepath.Join(privateDir(t), "client.json"), caPEM: string(s.caPEM(t)) + string(s.proxyCAPEM(t))}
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
	t.Setenv("HTTP_PROXY", "http://192.0.2.1:3128")
	t.Setenv("ALL_PROXY", "http://192.0.2.1:3128")
	t.Setenv("all_proxy", "http://192.0.2.1:3128")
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

// signalRun is credenza run in a process of its own, the test binary
// calling main, with the helper waiting for a signal as its child.
type signalRun struct {
	cmd  *exec.Cmd
	errb *lockedBuffer
	dir  string // run's temporary directory
}

// startRunProcess starts credenza run as a process of its own, the test
// binary calling main, with the helper in mode as its child. fg is what
// run's foreground check answers; extra is added to its environment.
func (f *runFixture) startRunProcess(t *testing.T, mode string, fg bool, extra ...string) *signalRun {
	t.Helper()
	args := append([]string{"-test.run=^TestHelperProcess$", "--"}, f.argvRun...)
	cmd := exec.Command(os.Args[0], append(args, childArgv()...)...)
	fgv := "0"
	if fg {
		fgv = "1"
	}
	cmd.Env = append(os.Environ(), helperMain+"=1", helperMode+"="+mode, helperFG+"="+fgv)
	cmd.Env = append(cmd.Env, extra...)
	r := &signalRun{cmd: cmd, errb: &lockedBuffer{}}
	cmd.Stderr = r.errb
	// A child left behind holds the stderr pipe; do not wait for it.
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	return r
}

// startSignalRun starts run as a process and waits until its child, the
// helper in mode, runs. fg is what run's foreground check answers.
func (f *runFixture) startSignalRun(t *testing.T, mode string, fg bool) *signalRun {
	t.Helper()
	r := f.startRunProcess(t, mode, fg)
	waitFor(t, "the child", func() bool {
		_, err := os.Stat(f.report)
		return err == nil
	})
	if l := f.leases(t); len(l) != 1 {
		t.Fatalf("leases while the child runs: %s", l)
	}
	r.dir = filepath.Dir(f.readReport(t).Env["NODE_EXTRA_CA_CERTS"])
	if filepath.Dir(r.dir) != f.tmp {
		t.Fatalf("temporary directory %s is not under %s", r.dir, f.tmp)
	}
	return r
}

// wait returns run's exit code.
func (r *signalRun) wait(t *testing.T) int {
	t.Helper()
	// A run that does not end fails the test instead of hanging it.
	timer := time.AfterFunc(60*time.Second, func() { r.cmd.Process.Kill() })
	defer timer.Stop()
	err := r.cmd.Wait()
	var exit *exec.ExitError
	if err == nil {
		return 0
	}
	if !errors.As(err, &exit) {
		t.Fatalf("run: %v", err)
	}
	return exit.ExitCode()
}

// TestRunRevokesOnSignal: each caught signal reaches the child when run
// is not in a terminal's foreground group; run exits 128 plus the
// signal, revokes the lease and removes its directory.
func TestRunRevokesOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT} {
		t.Run(sig.String(), func(t *testing.T) {
			f := newRunFixture(t)
			r := f.startSignalRun(t, "wait-signal", false)
			if err := r.cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if code := r.wait(t); code != 128+int(sig) {
				t.Fatalf("exit %d, want %d; stderr %q", code, 128+int(sig), r.errb)
			}
			if got := f.readReport(t).Signal; got != sig.String() {
				t.Fatalf("the child got signal %q", got)
			}
			if l := f.leases(t); len(l) != 0 {
				t.Fatalf("leases after the signal: %s", l)
			}
			assertNotExist(t, r.dir)
			assertEmptyDir(t, f.tmp)
		})
	}
}

// TestRunForegroundSignals: with run in the terminal's foreground group
// and the command in run's group, SIGINT to run does not reach the
// command (the terminal sends it there itself), SIGTERM does.
func TestRunForegroundSignals(t *testing.T) {
	f := newRunFixture(t)
	r := f.startSignalRun(t, "wait-signal", true)
	// Sent in this order and passed on, if at all, in this order: the
	// child records the first signal it gets.
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		if err := r.cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
	}
	if code := r.wait(t); code != 128+int(syscall.SIGTERM) {
		t.Fatalf("exit %d, want %d; stderr %q", code, 128+int(syscall.SIGTERM), r.errb)
	}
	if got := f.readReport(t).Signal; got != syscall.SIGTERM.String() {
		t.Fatalf("the child got signal %q first", got)
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the signal: %s", l)
	}
	assertNotExist(t, r.dir)
}

// TestRunForegroundChildOwnGroup: a command that left run's process
// group gets no SIGINT from the terminal, so run passes it on even in
// the foreground group.
func TestRunForegroundChildOwnGroup(t *testing.T) {
	f := newRunFixture(t)
	r := f.startSignalRun(t, "wait-signal-group", true)
	if err := r.cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if code := r.wait(t); code != 128+int(syscall.SIGINT) {
		t.Fatalf("exit %d, want %d; stderr %q", code, 128+int(syscall.SIGINT), r.errb)
	}
	if got := f.readReport(t).Signal; got != syscall.SIGINT.String() {
		t.Fatalf("the child got signal %q", got)
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the signal: %s", l)
	}
}

// TestTerminalForegroundWithoutTTY: in a session of its own a process
// has no controlling terminal, and terminalForeground is false.
func TestTerminalForegroundWithoutTTY(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), helperProbe+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "foreground=false" {
		t.Fatalf("probe printed %q", got)
	}
}

// TestRunSignalWhileCredenzaHangs: a credenza that never answers (its
// first request, the CA, hangs) does not hold run after a signal: it
// exits 128 plus the signal within the grace.
func TestRunSignalWhileCredenzaHangs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Held open, never answered.
			accepted <- c
		}
	}()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &apiclient.Config{
		URL: "https://" + localhostAddr(ln.Addr().String()), ServerKey: base64.StdEncoding.EncodeToString(pub),
		Name: "laptop", Key: base64.StdEncoding.EncodeToString(key.Seed()),
		ProxySecret: "EXAMPLE-NOT-A-SECRET-6", ProxyPort: 3128, UnlockHint: "credenza serve",
	}
	path := filepath.Join(privateDir(t), "client.json")
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "report.json")
	t.Setenv(helperReport, report)
	f := &runFixture{argvRun: []string{"run", "-config", path, "--"}, report: report}
	r := f.startRunProcess(t, "env", false)
	select {
	case c := <-accepted:
		t.Cleanup(func() { c.Close() })
	case <-time.After(30 * time.Second):
		t.Fatal("run did not connect")
	}
	start := time.Now()
	if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	code := r.wait(t)
	if elapsed := time.Since(start); elapsed > signalGrace+5*time.Second {
		t.Fatalf("run ended %v after the signal", elapsed)
	}
	if code != 128+int(syscall.SIGTERM) || r.errb.String() != "credenza: interrupted\n" {
		t.Fatalf("exit %d, stderr %q", code, r.errb)
	}
	assertNotExist(t, report)
}

// TestRunSignalDuringCARequest: a signal while the CA request hangs, with
// a real credenza, ends run within the grace; no lease was asked yet.
func TestRunSignalDuringCARequest(t *testing.T) {
	f := newRunFixture(t)
	mark := filepath.Join(t.TempDir(), "ca-asked")
	r := f.startRunProcess(t, "env", false, helperHangCA+"="+mark)
	waitFor(t, "the CA request", func() bool {
		_, err := os.Stat(mark)
		return err == nil
	})
	start := time.Now()
	if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	code := r.wait(t)
	if elapsed := time.Since(start); elapsed > signalGrace+5*time.Second {
		t.Fatalf("run ended %v after the signal", elapsed)
	}
	if code != 128+int(syscall.SIGTERM) || r.errb.String() != "credenza: interrupted\n" {
		t.Fatalf("exit %d, stderr %q", code, r.errb)
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the signal: %s", l)
	}
	// No lease was asked at all, not one asked and revoked.
	if n := auditCount(t, f.s.dir, "mint"); n != 0 {
		t.Fatalf("%d mint events after the signal, want 0", n)
	}
	assertNotExist(t, f.report)
	assertEmptyDir(t, f.tmp)
}

// TestRunSignalDuringProxyCheck: a SIGTERM while the proxy's TLS
// handshake hangs ends run within the grace, as during the requests; no
// lease is asked and the command never starts.
func TestRunSignalDuringProxyCheck(t *testing.T) {
	f := newRunFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Held open, never answered: the handshake hangs.
			accepted <- c
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	f.cfg.ProxyPort, _ = strconv.Atoi(port)
	if err := f.cfg.Save(f.path); err != nil {
		t.Fatal(err)
	}
	r := f.startRunProcess(t, "env", false)
	select {
	case c := <-accepted:
		t.Cleanup(func() { c.Close() })
	case <-time.After(30 * time.Second):
		t.Fatal("run did not reach the proxy")
	}
	start := time.Now()
	if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	code := r.wait(t)
	if elapsed := time.Since(start); elapsed > signalGrace+5*time.Second {
		t.Fatalf("run ended %v after the signal", elapsed)
	}
	if code != 128+int(syscall.SIGTERM) || r.errb.String() != "credenza: interrupted\n" {
		t.Fatalf("exit %d, stderr %q", code, r.errb)
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the signal: %s", l)
	}
	// No lease was asked at all, not one asked and revoked.
	if n := auditCount(t, f.s.dir, "mint"); n != 0 {
		t.Fatalf("%d mint events after the signal, want 0", n)
	}
	assertNotExist(t, f.report)
	assertEmptyDir(t, f.tmp)
}

// TestRunSignalDuringLeaseRequest: a SIGTERM while the lease request
// hangs ends run within the grace: the lease's own context still ends
// when the grace does.
func TestRunSignalDuringLeaseRequest(t *testing.T) {
	f := newRunFixture(t)
	mark := filepath.Join(t.TempDir(), "lease-asked")
	r := f.startRunProcess(t, "env", false, helperHangLease+"="+mark)
	waitFor(t, "the lease request", func() bool {
		_, err := os.Stat(mark)
		return err == nil
	})
	start := time.Now()
	if err := r.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	code := r.wait(t)
	if elapsed := time.Since(start); elapsed > signalGrace+5*time.Second {
		t.Fatalf("run ended %v after the signal", elapsed)
	}
	if code != 128+int(syscall.SIGTERM) || r.errb.String() != "credenza: interrupted\n" {
		t.Fatalf("exit %d, stderr %q", code, r.errb)
	}
	assertNotExist(t, f.report)
	assertEmptyDir(t, f.tmp)
}

// TestRunLeaseHasItsOwnBudget: the pre-flight (CA request and proxy
// handshake) runs under its own short deadline, and the lease request
// gets a fresh requestTimeout, not what the pre-flight left of a shared
// one.
func TestRunLeaseHasItsOwnBudget(t *testing.T) {
	f := newRunFixture(t)
	oldCA, oldLease := fetchCA, askLease
	t.Cleanup(func() { fetchCA, askLease = oldCA, oldLease })
	var caAt, caDL, leaseAt, leaseDL time.Time
	var caOK, leaseOK bool
	fetchCA = func(ctx context.Context, api *apiclient.Client) ([]byte, error) {
		caAt = time.Now()
		caDL, caOK = ctx.Deadline()
		return oldCA(ctx, api)
	}
	askLease = func(ctx context.Context, api *apiclient.Client, req any, l *mintedLease) error {
		leaseAt = time.Now()
		leaseDL, leaseOK = ctx.Deadline()
		return oldLease(ctx, api, req, l)
	}
	if code, io := f.run(t, "env"); code != 0 {
		t.Fatalf("exit %d stderr %q", code, io.errb)
	}
	if !caOK || !leaseOK {
		t.Fatalf("deadlines: CA %v, lease %v; want both", caOK, leaseOK)
	}
	if left := caDL.Sub(caAt); left > preflightTimeout {
		t.Fatalf("pre-flight has %v, want at most %v", left, preflightTimeout)
	}
	if left := leaseDL.Sub(leaseAt); left < requestTimeout-time.Second {
		t.Fatalf("lease request has %v, want about %v", left, requestTimeout)
	}
}

// localhostAddr is addr, a host:port, with the host localhost: run
// reaches the proxy by a DNS name only.
func localhostAddr(addr string) string {
	_, port, _ := net.SplitHostPort(addr)
	return net.JoinHostPort("localhost", port)
}

// TestForwardSignalRule: SIGINT and SIGQUIT, which a terminal sends to
// its whole foreground group, are forwarded only when run is not in that
// group; SIGTERM and SIGHUP always.
func TestForwardSignalRule(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	for _, c := range []struct {
		sig  os.Signal
		fg   func() bool
		want bool
	}{
		{syscall.SIGINT, yes, false}, {syscall.SIGQUIT, yes, false},
		{syscall.SIGTERM, yes, true}, {syscall.SIGHUP, yes, true},
		{syscall.SIGINT, no, true}, {syscall.SIGQUIT, no, true},
		{syscall.SIGTERM, no, true}, {syscall.SIGHUP, no, true},
	} {
		if got := forwardSignal(c.sig, c.fg); got != c.want {
			t.Errorf("forwardSignal(%v, foreground %v) = %v", c.sig, c.fg(), got)
		}
	}
	if !slices.Contains(forwardedSignals, os.Signal(syscall.SIGQUIT)) {
		t.Error("SIGQUIT is not caught")
	}
}

// TestForwardLoopForeground: in the foreground group the loop passes on
// only SIGTERM and SIGHUP.
func TestForwardLoopForeground(t *testing.T) {
	sigs := make(chan os.Signal, 4)
	stop := make(chan struct{})
	var mu sync.Mutex
	var sent []os.Signal
	done := make(chan struct{})
	go func() {
		defer close(done)
		forwardLoop(sigs, stop, func() bool { return true }, func(s os.Signal) {
			mu.Lock()
			defer mu.Unlock()
			sent = append(sent, s)
		})
	}()
	for _, s := range []os.Signal{syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP} {
		sigs <- s
	}
	waitFor(t, "two forwarded signals", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(sent) == 2
	})
	close(stop)
	<-done
	if !slices.Equal(sent, []os.Signal{syscall.SIGTERM, syscall.SIGHUP}) {
		t.Fatalf("forwarded %v", sent)
	}
}

// TestRunSignalBeforeLaunch: a signal caught after the lease, before the
// command starts, ends run with 128 plus the signal; the lease is revoked
// and no command runs. run's context is already cancelled, as a signal
// cancels it in main: the lease request does not depend on it.
func TestRunSignalBeforeLaunch(t *testing.T) {
	f := newRunFixture(t)
	old := beforeLaunch
	beforeLaunch = func(sigs chan<- os.Signal) { sigs <- syscall.SIGINT }
	t.Cleanup(func() { beforeLaunch = old })
	t.Setenv(helperMode, "env")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	io := newServeIO("", time.Now)
	code := run(ctx, append(slices.Clone(f.argvRun), childArgv()...), io.env)
	if code != 130 || io.errb.String() != "credenza: interrupted\n" {
		t.Fatalf("exit %d, stderr %q", code, io.errb)
	}
	assertNotExist(t, f.report)
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the signal: %s", l)
	}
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
		URL: "https://" + localhostAddr(addr), ServerKey: base64.StdEncoding.EncodeToString(pub),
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
		t.Errorf("ca.pem is not the credenza CA then the proxy CA")
	}
	if !strings.HasSuffix(rep.Bundle, f.caPEM) {
		t.Errorf("bundle.pem does not end with the credenza CA and the proxy CA")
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
	_, port, _ := net.SplitHostPort(f.s.proxyAddr)
	want := net.JoinHostPort("localhost", port)
	if u.Scheme != "https" || u.User.Username() != "laptop" || pw != f.cfg.ProxySecret || u.Host != want || u.Path != "" {
		t.Fatalf("HTTPS_PROXY is not https://laptop:<proxy secret>@%s", want)
	}
}

// TestRunProxyURLIsHTTPS: the proxy URL is https by the name of the
// client configuration's URL, and git is told the proxy CA file.
func TestRunProxyURLIsHTTPS(t *testing.T) {
	f := newRunFixture(t)
	if code, io := f.run(t, "env"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	env := f.readReport(t).Env
	for _, name := range []string{"HTTPS_PROXY", "https_proxy"} {
		if !strings.HasPrefix(env[name], "https://laptop:") || !strings.Contains(env[name], "@localhost:") {
			t.Errorf("%s is not https://laptop:<proxy secret>@localhost:<port>", name)
		}
	}
	if ca := env["NODE_EXTRA_CA_CERTS"]; ca == "" || env["GIT_PROXY_SSL_CAINFO"] != ca || filepath.Base(ca) != "ca.pem" {
		t.Errorf("GIT_PROXY_SSL_CAINFO = %q, want %q", env["GIT_PROXY_SSL_CAINFO"], ca)
	}
}

// TestRunProxyNameMismatch: a proxy whose certificate does not cover the
// host of the client's URL stops run before the command, with a fixed
// message that names the host and holds no secret; the lease is revoked.
func TestRunProxyNameMismatch(t *testing.T) {
	f := newRunFixture(t)
	f.s.stop()
	// The same state dir, served under another name.
	args := append(serveArgs(f.s.dir), "-proxy-name", "credenza-host")
	s := launchArgs(t, args, newServeIO(pass, time.Now))
	_, port, _ := net.SplitHostPort(s.proxyAddr)
	_, apiPort, _ := net.SplitHostPort(s.apiAddr)
	f.cfg.URL = "https://" + net.JoinHostPort("localhost", apiPort)
	f.cfg.ProxyPort, _ = strconv.Atoi(port)
	if err := f.cfg.Save(f.path); err != nil {
		t.Fatal(err)
	}
	api, err := apiclient.New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.api = api
	code, io := f.run(t, "env")
	want := "credenza: the proxy certificate does not cover localhost; run serve with -proxy-name localhost\n"
	if code != 1 || io.errb.String() != want {
		t.Fatalf("exit %d stderr %q, want 1 and %q", code, io.errb, want)
	}
	if _, err := os.Stat(f.report); err == nil {
		t.Fatal("the command ran")
	}
	if out := io.out.String() + io.errb.String(); strings.Contains(out, f.cfg.ProxySecret) {
		t.Fatal("output shows the proxy secret")
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the refusal: %d, want 0", len(l))
	}
	// The proxy is checked before the lease is asked: no mint, no revoke.
	if n := auditCount(t, f.s.dir, "mint") + auditCount(t, f.s.dir, "revoke"); n != 0 {
		t.Fatalf("%d mint or revoke events after the refusal, want 0", n)
	}
	assertEmptyDir(t, f.tmp)
}

// auditCount is the number of events of kind ev in the audit log of dir.
func auditCount(t *testing.T, dir, ev string) int {
	t.Helper()
	return strings.Count(readFile(t, filepath.Join(dir, "audit.log")), `"event":"`+ev+`"`)
}

// freePort is a loopback port nothing listens on.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// assertRunRefused checks a run stopped before the command with exactly
// want on stderr, no lease left or minted, no temporary files, and
// neither the proxy secret nor a proxy URL in its output.
func (f *runFixture) assertRunRefused(t *testing.T, code int, io *serveIO, want string) {
	t.Helper()
	if code != 1 || io.errb.String() != want {
		t.Fatalf("exit %d stderr %q, want 1 and %q", code, io.errb, want)
	}
	if _, err := os.Stat(f.report); err == nil {
		t.Fatal("the command ran")
	}
	out := io.out.String() + io.errb.String()
	if strings.Contains(out, f.cfg.ProxySecret) || strings.Contains(out, "https://") || strings.Contains(out, "@") {
		t.Fatal("output shows the proxy secret or a proxy URL")
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the refusal: %d, want 0", len(l))
	}
	if n := auditCount(t, f.s.dir, "mint"); n != 0 {
		t.Fatalf("%d mint events after the refusal, want 0", n)
	}
	assertEmptyDir(t, f.tmp)
}

// TestRunProxyUnreachable: nothing listens on the proxy port: run stops
// with the fixed handshake message, host and port only.
func TestRunProxyUnreachable(t *testing.T) {
	f := newRunFixture(t)
	f.cfg.ProxyPort = freePort(t)
	if err := f.cfg.Save(f.path); err != nil {
		t.Fatal(err)
	}
	code, io := f.run(t, "env")
	f.assertRunRefused(t, code, io, fmt.Sprintf("credenza: the proxy at localhost:%d did not complete a TLS handshake\n", f.cfg.ProxyPort))
}

// TestRunProxyOtherServer: a TLS server on the proxy port whose
// certificate is not from the proxy CA gets the handshake message, not
// the advice to change -proxy-name: the name is not what failed.
func TestRunProxyOtherServer(t *testing.T) {
	f := newRunFixture(t)
	other := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	f.cfg.ProxyPort = other.Listener.Addr().(*net.TCPAddr).Port
	if err := f.cfg.Save(f.path); err != nil {
		t.Fatal(err)
	}
	code, io := f.run(t, "env")
	f.assertRunRefused(t, code, io, fmt.Sprintf("credenza: the proxy at localhost:%d did not complete a TLS handshake\n", f.cfg.ProxyPort))
}

// TestRunNoProxyCA: a credenza that answers its own CA alone (one older
// than the TLS proxy) stops run before the lease.
func TestRunNoProxyCA(t *testing.T) {
	f := newRunFixture(t)
	old := fetchCA
	t.Cleanup(func() { fetchCA = old })
	first, _ := pem.Decode([]byte(f.caPEM))
	fetchCA = func(context.Context, *apiclient.Client) ([]byte, error) {
		return pem.EncodeToMemory(first), nil
	}
	code, io := f.run(t, "env")
	f.assertRunRefused(t, code, io, "credenza: the credenza answered no proxy CA; update credenza on the credenza host\n")
}

// TestRunProxyHostIP: a client URL with an IP address stops run before
// any request: the proxy has DNS names only.
func TestRunProxyHostIP(t *testing.T) {
	f := newRunFixture(t)
	f.cfg.URL = "https://192.0.2.1:8443"
	if err := f.cfg.Save(f.path); err != nil {
		t.Fatal(err)
	}
	code, io := f.run(t, "env")
	want := "credenza: the proxy needs a DNS name; enroll with a name, not 192.0.2.1\n"
	if code != 1 || io.errb.String() != want {
		t.Fatalf("exit %d stderr %q, want 1 and %q", code, io.errb, want)
	}
	if _, err := os.Stat(f.report); err == nil {
		t.Fatal("the command ran")
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases after the refusal: %d, want 0", len(l))
	}
	assertEmptyDir(t, f.tmp)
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
	env := f.readReport(t).Env
	out := io.out.String() + io.errb.String()
	for _, secret := range []string{env["EXAMPLE_TOKEN"], f.cfg.ProxySecret, env["HTTPS_PROXY"]} {
		if secret == "" || strings.Contains(out, secret) {
			t.Fatalf("output shows a secret, or the child lacks one")
		}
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

// TestRunInheritedCertFile: an inherited SSL_CERT_FILE naming a file is
// the system roots bundle.pem starts with.
func TestRunInheritedCertFile(t *testing.T) {
	f := newRunFixture(t)
	roots := filepath.Join(t.TempDir(), "roots.pem")
	const content = "EXAMPLE-ROOTS-NOT-A-CERTIFICATE\n"
	if err := os.WriteFile(roots, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", roots)
	if code, io := f.run(t, "env"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	if got := f.readReport(t).Bundle; got != content+f.caPEM {
		t.Fatalf("bundle.pem does not hold the inherited roots then the CA")
	}
}

// TestRunNoSystemRoots: without a system bundle run says so, once.
func TestRunNoSystemRoots(t *testing.T) {
	f := newRunFixture(t)
	old := systemRoots
	systemRoots = []string{filepath.Join(t.TempDir(), "missing.pem")}
	t.Cleanup(func() { systemRoots = old })
	t.Setenv("SSL_CERT_FILE", filepath.Join(t.TempDir(), "missing-too.pem"))
	code, io := f.run(t, "env")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	if want := "credenza: note: no system CA bundle found; bundle.pem holds only the credenza and proxy CAs\n"; io.errb.String() != want {
		t.Fatalf("stderr %q, want %q", io.errb, want)
	}
	if got := f.readReport(t).Bundle; got != f.caPEM {
		t.Fatal("bundle.pem is not the credenza and proxy CAs alone")
	}
}

// TestAgentEnvRefusesCollisions: a token env set twice, or equal to a
// variable run sets or removes (a proxy variable or a name the lease
// unsets), is refused with its name and never its value.
func TestAgentEnvRefusesCollisions(t *testing.T) {
	cfg := &apiclient.Config{URL: "https://credenza-host:8443", Name: "laptop", ProxySecret: "EXAMPLE-NOT-A-SECRET-4", ProxyPort: 3128}
	const value = "EXAMPLE-NOT-A-SECRET-5"
	for _, tc := range []struct {
		name   string
		tokens []issued
	}{
		{"HTTPS_PROXY", []issued{{Env: "HTTPS_PROXY", Token: value}}},
		{"SSL_CERT_FILE", []issued{{Env: "SSL_CERT_FILE", Token: value}}},
		{"EXAMPLE_TOKEN", []issued{{Env: "EXAMPLE_TOKEN", Token: value}, {Env: "EXAMPLE_TOKEN", Token: value}}},
		{"HTTP_PROXY", []issued{{Env: "HTTP_PROXY", Token: value}}},
		{"http_proxy", []issued{{Env: "http_proxy", Token: value}}},
		{"ALL_PROXY", []issued{{Env: "ALL_PROXY", Token: value}}},
		{"all_proxy", []issued{{Env: "all_proxy", Token: value}}},
		{"no_proxy", []issued{{Env: "no_proxy", Token: value}}},
		{"OLD_TOKEN", []issued{{Env: "OLD_TOKEN", Token: value}}},
	} {
		l := mintedLease{Tokens: tc.tokens, Unset: []string{"OLD_TOKEN"}}
		_, err := agentEnv(nil, cfg, "localhost", l, "/ca.pem", "/bundle.pem", adapted{})
		if err == nil || !strings.Contains(err.Error(), tc.name) || strings.Contains(err.Error(), value) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, err := agentEnv(nil, cfg, "localhost", mintedLease{Tokens: []issued{{Env: "EXAMPLE_TOKEN", Token: value}}}, "/ca.pem", "/bundle.pem", adapted{}); err != nil {
		t.Fatal(err)
	}
}

// TestNoteLocalLoginsChecksPath: a path the scope grammar refuses, or one
// with a character that does not print, gets no note even if it exists.
func TestNoteLocalLoginsChecksPath(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	for _, p := range []string{filepath.Join(base, "outside"), filepath.Join(home, "ok"), filepath.Join(home, "a\u202eb")} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	errb := &lockedBuffer{}
	c := &cli{ctx: context.Background(), e: env{stderr: errb}}
	c.noteLocalLogins([]string{"~/../outside", "~/a\u202eb", "~/ok"})
	want := "credenza: note: " + filepath.Join(home, "ok") + " holds a local login; an agent started without credenza run would use it\n"
	if errb.String() != want {
		t.Fatalf("stderr %q, want %q", errb, want)
	}
}

// TestRunExplicitScope: -scope asks the named scope, not the default.
func TestRunExplicitScope(t *testing.T) {
	spec := map[string]any{"perms": []string{"mint", "proxy"}, "mint": []string{"laptop-dev", "laptop-ops"}, "default_scope": "laptop-dev"}
	f := newRunFixtureWith(t, spec, func(s *served) {
		s.adminOK(t, "PUT", "/v1/admin/scopes/laptop-ops", map[string]any{"grants": []map[string]any{{
			"env": "OTHER_TOKEN", "secret": "example-token", "ttl": "1h",
			"allow": []map[string]any{{"host": "api.example.com", "methods": []string{"GET"}, "paths": []string{"/v1/"}}},
		}}})
	})
	f.argvRun = []string{"run", "-config", f.path, "-scope", "laptop-ops", "--"}
	if code, io := f.run(t, "env"); code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	env := f.readReport(t).Env
	if !strings.HasPrefix(env["OTHER_TOKEN"], "crz_") || env["EXAMPLE_TOKEN"] != "" {
		t.Fatal("the child does not hold exactly the token of laptop-ops")
	}
}

// TestRunCommandNotStarted: a missing command exits 127, one that cannot
// be executed 126, as a shell does; the lease is revoked.
func TestRunCommandNotStarted(t *testing.T) {
	f := newRunFixture(t)
	plain := filepath.Join(t.TempDir(), "plain")
	if err := os.WriteFile(plain, []byte("EXAMPLE"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cmd  string
		code int
		msg  string
	}{
		{filepath.Join(t.TempDir(), "missing"), 127, "credenza: command not found\n"},
		{"credenza-test-no-such-command", 127, "credenza: command not found\n"},
		{plain, 126, "credenza: command is not executable\n"},
	} {
		io := newServeIO("", time.Now)
		code := run(context.Background(), append(slices.Clone(f.argvRun), tc.cmd), io.env)
		if code != tc.code || io.errb.String() != tc.msg {
			t.Errorf("%s: exit %d, stderr %q", tc.cmd, code, io.errb)
		}
	}
	if l := f.leases(t); len(l) != 0 {
		t.Fatalf("leases left: %s", l)
	}
	assertEmptyDir(t, f.tmp)
}

func TestExitCodeWithoutState(t *testing.T) {
	if got := exitCode(nil); got != 1 {
		t.Fatalf("exitCode(nil) = %d", got)
	}
}

// TestWriteCAUnusableCandidates: an inherited SSL_CERT_FILE that cannot
// be read, or whose Stat fails for a reason other than not existing,
// gives way to the next candidate; with none usable bundle.pem is the CA
// alone and no error is returned.
func TestWriteCAUnusableCandidates(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("EXAMPLE-NOT-A-CERTIFICATE")}))
	base := t.TempDir()
	unreadable := filepath.Join(base, "unreadable.pem")
	if err := os.WriteFile(unreadable, []byte("EXAMPLE-UNREADABLE\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(base, "plain")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	notDir := filepath.Join(plain, "roots.pem") // Stat fails with ENOTDIR
	good := filepath.Join(base, "good.pem")
	const content = "EXAMPLE-ROOTS-NOT-A-CERTIFICATE\n"
	if err := os.WriteFile(good, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	old := systemRoots
	t.Cleanup(func() { systemRoots = old })
	for _, tc := range []struct {
		name      string
		inherited string
		system    []string
		bundle    string
		roots     bool
	}{
		{"unreadable inherited", unreadable, []string{good}, content + ca, true},
		{"not a directory", notDir, []string{good}, content + ca, true},
		{"none usable", unreadable, []string{notDir, unreadable}, ca, false},
	} {
		systemRoots = tc.system
		dir := t.TempDir()
		_, bundleFile, roots, err := writeCA(dir, []byte(ca), tc.inherited)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if roots != tc.roots || readFile(t, bundleFile) != tc.bundle {
			t.Errorf("%s: roots %v, bundle.pem not as expected", tc.name, roots)
		}
	}
}

// TestVerifyProxyCases: only a proxy CA leaf for other names is
// errNotCovered; another authority or an expired leaf is not.
func TestVerifyProxyCases(t *testing.T) {
	newCA := func(names []string, at time.Time) (*ca.CA, *x509.CertPool) {
		t.Helper()
		certPEM, keyPEM, err := ca.NewProxy(names, at)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ca.Load(certPEM, keyPEM, func() time.Time { return at })
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(certPEM)
		return c, pool
	}
	leaf := func(c *ca.CA, names ...string) []*x509.Certificate {
		t.Helper()
		l, err := c.ServerLeaf(names)
		if err != nil {
			t.Fatal(err)
		}
		return []*x509.Certificate{l.Leaf}
	}
	now := time.Now()
	proxyCA, roots := newCA([]string{"localhost", "credenza-host"}, now)
	otherCA, _ := newCA([]string{"localhost"}, now)
	oldCA, oldRoots := newCA([]string{"localhost", "credenza-host"}, now.AddDate(0, -1, 0))
	if err := verifyProxy(leaf(proxyCA, "localhost"), "localhost", roots); err != nil {
		t.Errorf("matching leaf: %v", err)
	}
	if err := verifyProxy(leaf(proxyCA, "credenza-host"), "localhost", roots); !errors.Is(err, errNotCovered) {
		t.Errorf("leaf for another name: %v, want errNotCovered", err)
	}
	if err := verifyProxy(leaf(otherCA, "localhost"), "localhost", roots); err == nil || errors.Is(err, errNotCovered) {
		t.Errorf("leaf of another authority: %v, want a verification error", err)
	}
	if err := verifyProxy(leaf(oldCA, "credenza-host"), "localhost", oldRoots); err == nil || errors.Is(err, errNotCovered) {
		t.Errorf("expired leaf for another name: %v, want a verification error", err)
	}
	if err := verifyProxy(nil, "localhost", roots); err == nil || errors.Is(err, errNotCovered) {
		t.Errorf("no certificate: %v", err)
	}
}

// runAs runs credenza run in this process with the helper in mode,
// launched through a link named tool, so run sees that command name.
func (f *runFixture) runAs(t *testing.T, mode, tool string) (code int, io *serveIO) {
	t.Helper()
	self, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), tool)
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv(helperMode, mode)
	io = newServeIO("", time.Now)
	argv := append(slices.Clone(f.argvRun), link, "-test.run=^TestHelperProcess$")
	return run(context.Background(), argv, io.env), io
}

// codexLease makes the lease's first token a chatgpt-codex one with an
// account id, and adds extra tokens to it: serve has no Codex login to
// renew, and the shape of a mint answer is tested with serve.
func codexLease(t *testing.T, extra ...issued) {
	t.Helper()
	orig := askLease
	t.Cleanup(func() { askLease = orig })
	askLease = func(ctx context.Context, api *apiclient.Client, req any, l *mintedLease) error {
		if err := orig(ctx, api, req, l); err != nil {
			return err
		}
		l.Tokens[0].Type, l.Tokens[0].Profile = "refresh", codexProfile
		l.Tokens[0].Meta = map[string]string{"account_id": "acct-example"}
		l.Tokens = append(l.Tokens, extra...)
		return nil
	}
}

// codexHomeConfig writes a config.toml in HOME/.codex and returns it.
func (f *runFixture) codexHomeConfig(t *testing.T) string {
	t.Helper()
	return writeCodexFile(t, filepath.Join(f.home, ".codex"), "config.toml", "model = \"example\"\n")
}

func TestRunCodexAdapterEnv(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t)
	config := f.codexHomeConfig(t)
	t.Setenv("CODEX_HOME", "")
	t.Setenv("OPENAI_API_KEY", "EXAMPLE-NOT-A-SECRET-2")
	t.Setenv("CODEX_API_KEY", "EXAMPLE-NOT-A-SECRET-3")
	// The token's own variable, inherited: dropped too.
	t.Setenv("EXAMPLE_TOKEN", "EXAMPLE-NOT-A-SECRET-6")

	code, io := f.runAs(t, "env", "codex")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	rep := f.readReport(t)
	ch := rep.Env["CODEX_HOME"]
	runDir := filepath.Dir(ch)
	if filepath.Base(ch) != "codex-home" || filepath.Dir(rep.Env["NODE_EXTRA_CA_CERTS"]) != runDir {
		t.Fatalf("CODEX_HOME %q is not in run's directory", ch)
	}
	for _, gone := range []string{"OPENAI_API_KEY", "CODEX_API_KEY", "EXAMPLE_TOKEN"} {
		if _, ok := rep.Env[gone]; ok {
			t.Errorf("the child sees %s", gone)
		}
	}
	if rep.CodexConfig != "model = \"example\"\n" {
		t.Errorf("the child reads config.toml %q", rep.CodexConfig)
	}
	var auth struct {
		Tokens struct {
			AccessToken string `json:"access_token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal([]byte(rep.CodexAuth), &auth); err != nil || !strings.HasPrefix(auth.Tokens.AccessToken, "crz_") {
		t.Errorf("auth.json holds no credenza token: %v", err)
	}
	assertNotExist(t, runDir)
	if got := readFile(t, config); got != "model = \"example\"\n" {
		t.Fatalf("the original config.toml reads %q", got)
	}
}

func TestRunNoAdapterExportsToken(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t)
	inherited := filepath.Join(f.home, "codex-elsewhere")
	t.Setenv("CODEX_HOME", inherited)

	code, io := f.runAs(t, "env", "other-tool")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	rep := f.readReport(t)
	if !strings.HasPrefix(rep.Env["EXAMPLE_TOKEN"], "crz_") {
		t.Errorf("EXAMPLE_TOKEN is not exported")
	}
	if rep.Env["CODEX_HOME"] != inherited {
		t.Errorf("CODEX_HOME changed to %q", rep.Env["CODEX_HOME"])
	}
}

func TestRunTwoSecretsSameAdapter(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t, issued{Env: "OTHER_TOKEN", Token: "EXAMPLE-NOT-A-SECRET-4", Type: "refresh", Profile: codexProfile,
		Meta: map[string]string{"account_id": "acct-example"}})

	code, io := f.runAs(t, "env", "codex")
	if code != exitErr {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	want := "credenza: scope has two secrets for the codex-chatgpt adapter; narrow it with -scope\n"
	if io.errb.String() != want {
		t.Fatalf("stderr %q, want %q", io.errb, want)
	}
	assertNotExist(t, f.report)
	assertEmptyDir(t, f.tmp)
}

func TestRunCodexTokenEnvCollision(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t, issued{Env: "CODEX_HOME", Token: "EXAMPLE-NOT-A-SECRET-5", Type: "static"})

	code, io := f.runAs(t, "env", "codex")
	if code != exitErr {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	want := "credenza: the credenza answered a token for CODEX_HOME, which the codex-chatgpt adapter sets\n"
	if io.errb.String() != want {
		t.Fatalf("stderr %q, want %q", io.errb, want)
	}
	assertNotExist(t, f.report)
}

func TestRunCodexMissingAccountID(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t)
	orig := askLease
	askLease = func(ctx context.Context, api *apiclient.Client, req any, l *mintedLease) error {
		err := orig(ctx, api, req, l)
		l.Tokens[0].Meta = nil
		return err
	}

	code, io := f.runAs(t, "env", "codex")
	if code != exitErr {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	if want := "credenza: secret for EXAMPLE_TOKEN has no account_id\n"; io.errb.String() != want {
		t.Fatalf("stderr %q, want %q", io.errb, want)
	}
	assertNotExist(t, f.report)
	assertEmptyDir(t, f.tmp)
}

func TestRunCodexNoSecretsOnOutput(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t)
	f.codexHomeConfig(t)

	code, io := f.runAs(t, "env", "codex")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	rep := f.readReport(t)
	var auth struct {
		Tokens struct {
			AccessToken string `json:"access_token"`
			IDToken     string `json:"id_token"`
		} `json:"tokens"`
	}
	if err := json.Unmarshal([]byte(rep.CodexAuth), &auth); err != nil {
		t.Fatal(err)
	}
	out := io.out.String() + io.errb.String()
	for _, secret := range []string{auth.Tokens.AccessToken, auth.Tokens.IDToken, f.cfg.ProxySecret, rep.Env["HTTPS_PROXY"]} {
		if secret == "" || strings.Contains(out, secret) {
			t.Fatalf("output shows a secret, or the child lacks one")
		}
	}
}

// TestRunCodexTakenTokenExempt: a token the adapter takes is not exported,
// so its env may be a name the adapter removes.
func TestRunCodexTakenTokenExempt(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t)
	orig := askLease
	askLease = func(ctx context.Context, api *apiclient.Client, req any, l *mintedLease) error {
		err := orig(ctx, api, req, l)
		l.Tokens[0].Env = "OPENAI_API_KEY"
		return err
	}
	t.Setenv("OPENAI_API_KEY", "EXAMPLE-NOT-A-SECRET-7")

	code, io := f.runAs(t, "env", "codex")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	rep := f.readReport(t)
	if _, ok := rep.Env["OPENAI_API_KEY"]; ok {
		t.Errorf("the child sees OPENAI_API_KEY")
	}
	if ch := rep.Env["CODEX_HOME"]; filepath.Base(ch) != "codex-home" || filepath.Dir(ch) != filepath.Dir(rep.Env["NODE_EXTRA_CA_CERTS"]) {
		t.Errorf("CODEX_HOME %q is not the adapter's", ch)
	}
	if !strings.Contains(rep.CodexAuth, `"access_token":"crz_`) {
		t.Errorf("auth.json holds no credenza token")
	}
}

// TestRunCodexEntryNote: an entry of the Codex home that cannot be checked
// gives one fixed note on stderr, and the command still runs.
func TestRunCodexEntryNote(t *testing.T) {
	f := newRunFixture(t)
	codexLease(t)
	t.Setenv("CODEX_HOME", "")
	loop := filepath.Join(f.home, ".codex", "history.jsonl")
	if err := os.MkdirAll(filepath.Dir(loop), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}

	code, io := f.runAs(t, "env", "codex")
	if code != 0 {
		t.Fatalf("exit %d; stderr %q", code, io.errb)
	}
	if want := "credenza: note: cannot check history.jsonl in the Codex home; not linked\n"; io.errb.String() != want {
		t.Fatalf("stderr %q, want %q", io.errb, want)
	}
}

// TestProxyHostPrefersProxyName: the proxy is reached by the name the
// server published, which may differ from the host of the API URL; with
// none, by the host of the URL, which must then be a DNS name.
func TestProxyHostPrefersProxyName(t *testing.T) {
	cfg := &apiclient.Config{URL: "https://192.0.2.1:8443", ProxyName: "proxy.example.test"}
	if got, err := proxyHostFor(cfg); err != nil || got != "proxy.example.test" {
		t.Fatalf("proxyHostFor = %q, %v", got, err)
	}
	cfg = &apiclient.Config{URL: "https://credenza-host:8443"}
	if got, err := proxyHostFor(cfg); err != nil || got != "credenza-host" {
		t.Fatalf("proxyHostFor = %q, %v", got, err)
	}
	cfg = &apiclient.Config{URL: "https://192.0.2.1:8443"}
	if _, err := proxyHostFor(cfg); err == nil || !strings.Contains(err.Error(), "needs a DNS name") {
		t.Fatalf("proxyHostFor with an IP URL and no proxy name = %v", err)
	}
}
