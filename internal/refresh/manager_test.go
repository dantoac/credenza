// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package refresh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/state"
)

const secretName = "example-secret"

func testProfile() policy.Profile {
	return policy.Profile{
		TokenURL:   "https://auth.example.com/oauth/token",
		ClientID:   "example-client",
		Encoding:   "json",
		Scheme:     "Bearer",
		Lifetime:   []string{"expires_in"},
		MarginText: "5m",
	}
}

// env is the world a Manager sees in a test: a clock, the stored refresh
// tokens, and recording fakes for Exchange, Rotate, Live and Audit.
type env struct {
	mu        sync.Mutex
	now       time.Time
	secrets   map[string]Entry
	sent      []string // refresh tokens passed to Exchange, in order
	rotations [][3]string
	rotateErr []error // returned by the next Rotate calls, then nil
	live      bool
	events    []audit.Event
	logs      lockedBuffer
	// exchange answers an Exchange call; the default gives
	// EXAMPLE-ACCESS-<n>, valid one hour.
	exchange func(n int, refreshToken string, now time.Time) (Result, error)
}

// lockedBuffer is a bytes.Buffer safe for concurrent use.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newEnv() *env {
	return &env{
		now:     testNow,
		secrets: map[string]Entry{secretName: {RefreshToken: "EXAMPLE-REFRESH-1", Profile: testProfile()}},
		exchange: func(n int, _ string, now time.Time) (Result, error) {
			return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour), Source: "expires_in"}, nil
		},
	}
}

func (e *env) Now() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func (e *env) setRefresh(tok string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	en := e.secrets[secretName]
	en.RefreshToken = tok
	e.secrets[secretName] = en
}

func (e *env) calls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.sent)
}

func (e *env) audits() []audit.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]audit.Event(nil), e.events...)
}

func (e *env) config() Config {
	return Config{
		Secrets: func() map[string]Entry {
			e.mu.Lock()
			defer e.mu.Unlock()
			out := map[string]Entry{}
			for k, v := range e.secrets {
				out[k] = v
			}
			return out
		},
		Rotate: func(name, old, new string) error {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.rotations = append(e.rotations, [3]string{name, old, new})
			if len(e.rotateErr) > 0 {
				err := e.rotateErr[0]
				e.rotateErr = e.rotateErr[1:]
				if err != nil {
					return err
				}
			}
			en := e.secrets[name]
			en.RefreshToken = new
			e.secrets[name] = en
			return nil
		},
		Live: func(string) bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.live
		},
		Audit: func(ev audit.Event) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.events = append(e.events, ev)
		},
		Exchange: func(_ context.Context, _ policy.Profile, refreshToken string, now time.Time) (Result, error) {
			e.mu.Lock()
			e.sent = append(e.sent, refreshToken)
			n, fn := len(e.sent), e.exchange
			e.mu.Unlock()
			return fn(n, refreshToken, now)
		},
		Now:      e.Now,
		ErrorLog: log.New(&e.logs, "", 0),
	}
}

func token(t *testing.T, m *Manager) string {
	t.Helper()
	tok, err := m.Token(context.Background(), secretName)
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	return tok
}

func status(t *testing.T, m *Manager) Status {
	t.Helper()
	st, ok := m.Status(secretName)
	if !ok {
		t.Fatal("Status: unknown secret")
	}
	return st
}

// reasons returns the decision and reason of every audit event.
func reasons(evs []audit.Event) []string {
	var out []string
	for _, ev := range evs {
		out = append(out, ev.Decision+" "+ev.Reason)
	}
	return out
}

func TestTokenRenewsWhenMissing(t *testing.T) {
	e := newEnv()
	m := New(e.config())
	if st := status(t, m); st.State != "idle" {
		t.Fatalf("State before any Token = %q, want idle", st.State)
	}
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-1" {
		t.Fatalf("Token = %q, want EXAMPLE-ACCESS-1", tok)
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
	st := status(t, m)
	if st.State != "ok" || !st.Expires.Equal(testNow.Add(time.Hour)) || !st.LastRefresh.Equal(testNow) {
		t.Fatalf("Status = %+v, want ok, expiring in 1h, refreshed now", st)
	}
	if _, ok := m.Status("missing"); ok {
		t.Fatal("Status of an unknown secret is known")
	}
	if _, err := m.Token(context.Background(), "missing"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("Token of an unknown secret = %v, want ErrNoSecret", err)
	}
}

func TestTokenWithinMargin(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(6 * time.Minute), Source: "expires_in"}, nil
	}
	m := New(e.config())
	token(t, m)
	token(t, m)
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls with 6 min left = %d, want 1", n)
	}
	e.advance(time.Minute - time.Nanosecond)
	token(t, m)
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls just outside the margin = %d, want 1", n)
	}
	e.advance(time.Nanosecond) // expiry minus 5 minutes
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token within the margin = %q, want EXAMPLE-ACCESS-2", tok)
	}
	if n := e.calls(); n != 2 {
		t.Fatalf("Exchange calls within the margin = %d, want 2", n)
	}
}

func TestTokenSingleFlight(t *testing.T) {
	e := newEnv()
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		entered <- struct{}{}
		<-release
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour)}, nil
	}
	m := New(e.config())
	const callers = 20
	got := make(chan string, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := m.Token(context.Background(), secretName)
			if err != nil {
				t.Errorf("Token: %v", err)
			}
			got <- tok
		}()
	}
	<-entered
	// Release only once every caller, the leader included, waits on the
	// one renewal.
	deadline := time.Now().Add(10 * time.Second)
	for m.waits.Load() < callers {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d callers wait on the renewal", m.waits.Load(), callers)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(got)
	for tok := range got {
		if tok != "EXAMPLE-ACCESS-1" {
			t.Fatalf("a caller got %q, want EXAMPLE-ACCESS-1", tok)
		}
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
}

func TestTokenWaiterHonorsContext(t *testing.T) {
	e := newEnv()
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		entered <- struct{}{}
		<-release
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour)}, nil
	}
	m := New(e.config())
	first := make(chan string, 1)
	go func() {
		tok, _ := m.Token(context.Background(), secretName)
		first <- tok
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	waiterErr := make(chan error, 1)
	go func() {
		_, err := m.Token(ctx, secretName)
		waiterErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-waiterErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter = %v, want context.Canceled", err)
	}
	close(release)
	if tok := <-first; tok != "EXAMPLE-ACCESS-1" {
		t.Fatalf("other caller got %q, want EXAMPLE-ACCESS-1", tok)
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
}

func TestRotationPersistedBeforeUse(t *testing.T) {
	e := newEnv()
	var rotatedBeforeReturn bool
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
	}
	cfg := e.config()
	rotate := cfg.Rotate
	cfg.Rotate = func(name, old, new string) error {
		rotatedBeforeReturn = true
		return rotate(name, old, new)
	}
	m := New(cfg)
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-1" || !rotatedBeforeReturn {
		t.Fatalf("Token = %q, rotated before = %v", tok, rotatedBeforeReturn)
	}
	want := [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	if len(e.rotations) != 1 || e.rotations[0] != want {
		t.Fatalf("rotations = %v, want [%v]", e.rotations, want)
	}
	// The next renewal sends the rotated refresh token.
	e.advance(time.Hour)
	token(t, m)
	if e.sent[1] != "EXAMPLE-REFRESH-2" {
		t.Fatalf("second renewal sent %q, want EXAMPLE-REFRESH-2", e.sent[1])
	}
}

func TestRotateWriteFailureHoldsResult(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
	}
	e.rotateErr = []error{errors.New("disk full")}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a failed rotate write = %v, want ErrUnavailable", err)
	}
	if st := status(t, m); st.State != "retrying" || st.LastError != "rotate-write" {
		t.Fatalf("Status = %+v, want retrying with rotate-write", st)
	}
	e.advance(5*time.Second - time.Nanosecond)
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token during the wait = %v, want ErrUnavailable", err)
	}
	if len(e.rotations) != 1 {
		t.Fatalf("rotations during the wait = %d, want 1", len(e.rotations))
	}
	e.advance(time.Nanosecond)
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-1" {
		t.Fatalf("Token after the write = %q, want EXAMPLE-ACCESS-1", tok)
	}
	want := [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	if len(e.rotations) != 2 || e.rotations[1] != want {
		t.Fatalf("rotations = %v, want a second %v", e.rotations, want)
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
	if st := status(t, m); st.State != "ok" {
		t.Fatalf("State after the write = %q, want ok", st.State)
	}
}

func TestReplaceDuringRefreshDiscardsResult(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), RefreshToken: "EXAMPLE-REFRESH-3", Expires: now.Add(time.Hour)}, nil
	}
	cfg := e.config()
	rotate := cfg.Rotate
	first := true
	cfg.Rotate = func(name, old, new string) error {
		if first {
			// The owner loads another login while the renewal runs.
			first = false
			e.setRefresh("EXAMPLE-REFRESH-2")
			return fmt.Errorf("secret %q: %w", name, state.ErrRotateStale)
		}
		return rotate(name, old, new)
	}
	m := New(cfg)
	if tok, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token with a discarded result = %q, %v, want ErrUnavailable", tok, err)
	}
	if logs := e.logs.String(); !strings.Contains(logs, secretName) || strings.Contains(logs, "EXAMPLE-") {
		t.Fatalf("ErrorLog after a discard = %q, want a line naming the secret and no value", logs)
	}
	if st := status(t, m); st.State != "idle" {
		t.Fatalf("State = %q, want idle", st.State)
	}
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("next Token = %q, want EXAMPLE-ACCESS-2", tok)
	}
	if got := e.sent[1]; got != "EXAMPLE-REFRESH-2" {
		t.Fatalf("next renewal sent %q, want EXAMPLE-REFRESH-2", got)
	}
}

func TestPermanentErrorNeedsLoginOnce(t *testing.T) {
	e := newEnv()
	e.exchange = func(int, string, time.Time) (Result, error) {
		return Result{}, &PermanentError{Status: 400, Code: "invalid_grant"}
	}
	m := New(e.config())
	for i := range 11 {
		if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrNeedsLogin) {
			t.Fatalf("Token call %d = %v, want ErrNeedsLogin", i, err)
		}
	}
	m.pass(context.Background())
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
	st := status(t, m)
	if st.State != "needs-login" || st.LastError != "invalid_grant" {
		t.Fatalf("Status = %+v, want needs-login with invalid_grant", st)
	}
	got := reasons(e.audits())
	if len(got) != 1 || got[0] != "deny needs-login invalid_grant" {
		t.Fatalf("audit = %q, want one deny needs-login invalid_grant", got)
	}
	if ev := e.audits()[0]; ev.Event != "refresh" || ev.Secret != secretName {
		t.Fatalf("audit event = %+v, want refresh for %s", ev, secretName)
	}
}

func TestNeedsLoginClearedByNewToken(t *testing.T) {
	e := newEnv()
	refuse := true
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		if refuse {
			return Result{}, &PermanentError{Status: 400, Code: "invalid_grant"}
		}
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour)}, nil
	}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrNeedsLogin) {
		t.Fatalf("Token = %v, want ErrNeedsLogin", err)
	}
	e.setRefresh("EXAMPLE-REFRESH-2")
	refuse = false
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token after a new refresh token = %q, want EXAMPLE-ACCESS-2", tok)
	}
	if e.sent[1] != "EXAMPLE-REFRESH-2" {
		t.Fatalf("renewal sent %q, want EXAMPLE-REFRESH-2", e.sent[1])
	}

	refuse = true
	e.advance(time.Hour)
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrNeedsLogin) {
		t.Fatalf("Token = %v, want ErrNeedsLogin", err)
	}
	m.Forget(secretName)
	refuse = false
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-4" {
		t.Fatalf("Token after Forget = %q, want EXAMPLE-ACCESS-4", tok)
	}
	if n := e.calls(); n != 4 {
		t.Fatalf("Exchange calls = %d, want 4", n)
	}
}

func TestTransientKeepsOldToken(t *testing.T) {
	e := newEnv()
	fail := false
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		if fail {
			return Result{}, errors.New("refresh endpoint unreachable")
		}
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour)}, nil
	}
	m := New(e.config())
	token(t, m)
	fail = true
	e.advance(56 * time.Minute) // within the margin, not expired
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-1" {
		t.Fatalf("Token after a transient failure = %q, want EXAMPLE-ACCESS-1", tok)
	}
	if st := status(t, m); st.State != "retrying" || st.LastError != "transient" {
		t.Fatalf("Status = %+v, want retrying with transient", st)
	}
	calls := e.calls()
	for _, wait := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second} {
		e.advance(wait - time.Nanosecond)
		token(t, m)
		if n := e.calls(); n != calls {
			t.Fatalf("Exchange during a %v wait: %d calls, want %d", wait, n, calls)
		}
		e.advance(time.Nanosecond)
		token(t, m)
		calls++
		if n := e.calls(); n != calls {
			t.Fatalf("Exchange after a %v wait: %d calls, want %d", wait, n, calls)
		}
	}
	// The token has expired by now; the wait keeps doubling to 5 minutes.
	for _, wait := range []time.Duration{40 * time.Second, 80 * time.Second, 160 * time.Second, 5 * time.Minute, 5 * time.Minute} {
		e.advance(wait - time.Nanosecond)
		m.Token(context.Background(), secretName)
		if n := e.calls(); n != calls {
			t.Fatalf("Exchange during a %v wait: %d calls, want %d", wait, n, calls)
		}
		e.advance(time.Nanosecond)
		m.Token(context.Background(), secretName)
		calls++
		if n := e.calls(); n != calls {
			t.Fatalf("Exchange after a %v wait: %d calls, want %d", wait, n, calls)
		}
	}
	// A success resets the wait to 5 seconds.
	fail = false
	e.advance(5 * time.Minute)
	token(t, m)
	calls++
	fail = true
	e.advance(56 * time.Minute)
	token(t, m)
	calls++
	e.advance(5 * time.Second)
	token(t, m)
	calls++
	if n := e.calls(); n != calls {
		t.Fatalf("Exchange after a success: %d calls, want %d", n, calls)
	}
	got := reasons(e.audits())
	want := []string{"allow", "deny transient", "allow", "deny transient"}
	if len(got) != len(want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("audit = %q, want %q", got, want)
		}
	}
}

func TestTransientExpiredUnavailable(t *testing.T) {
	e := newEnv()
	fail := false
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		if fail {
			return Result{}, errors.New("refresh endpoint unreachable")
		}
		return Result{AccessToken: "EXAMPLE-ACCESS-1", Expires: now.Add(time.Hour)}, nil
	}
	m := New(e.config())
	token(t, m)
	fail = true
	e.advance(time.Hour)
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token with an expired token and a failure = %v, want ErrUnavailable", err)
	}
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token during the wait = %v, want ErrUnavailable", err)
	}
}

func TestNoExpiryDoesNotLoop(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: "EXAMPLE-ACCESS-1", Expires: now.Add(DefaultLifetime), Source: "default"}, nil
	}
	m := New(e.config())
	for range 100 {
		token(t, m)
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
	// A margin as long as the lifetime still leaves the token usable.
	e2 := newEnv()
	e2.secrets[secretName] = Entry{RefreshToken: "EXAMPLE-REFRESH-1", Profile: func() policy.Profile {
		p := testProfile()
		p.MarginText = "1h"
		return p
	}()}
	e2.exchange = e.exchange
	m2 := New(e2.config())
	for range 100 {
		token(t, m2)
	}
	if n := e2.calls(); n != 1 {
		t.Fatalf("Exchange calls with a 1h margin = %d, want 1", n)
	}
}

func TestStaleForcesRenewal(t *testing.T) {
	e := newEnv()
	m := New(e.config())
	tok := token(t, m)
	m.Stale(secretName, tok)
	if got := token(t, m); got != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token after Stale = %q, want EXAMPLE-ACCESS-2", got)
	}
	evs := e.audits()
	if len(evs) != 2 || !strings.HasPrefix(evs[1].Reason, "trigger=stale ") {
		t.Fatalf("audit = %q, want a second allow with trigger=stale", reasons(evs))
	}
	if !strings.HasPrefix(evs[0].Reason, "trigger=request ") {
		t.Fatalf("first audit = %q, want trigger=request", evs[0].Reason)
	}
}

func TestStaleRateLimited(t *testing.T) {
	e := newEnv()
	m := New(e.config())
	m.Stale(secretName, token(t, m))
	tok := token(t, m)
	if n := e.calls(); n != 2 {
		t.Fatalf("Exchange calls = %d, want 2", n)
	}
	e.advance(StaleInterval - time.Second)
	m.Stale(secretName, tok)
	token(t, m)
	if n := e.calls(); n != 2 {
		t.Fatalf("Exchange calls after a mark at 29 s = %d, want 2", n)
	}
	e.advance(time.Second)
	m.Stale(secretName, tok)
	token(t, m)
	if n := e.calls(); n != 3 {
		t.Fatalf("Exchange calls after a mark at 30 s = %d, want 3", n)
	}
}

func TestStaleOldValueIgnored(t *testing.T) {
	e := newEnv()
	m := New(e.config())
	token(t, m)
	m.Stale(secretName, "EXAMPLE-ACCESS-0")
	m.Stale(secretName, "")
	m.Stale("missing", "EXAMPLE-ACCESS-1")
	token(t, m)
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
}

func TestPassRenewsOnlyWithLiveLease(t *testing.T) {
	e := newEnv()
	m := New(e.config())
	m.pass(context.Background())
	if n := e.calls(); n != 0 {
		t.Fatalf("pass with no lease and no token: %d calls, want 0", n)
	}
	token(t, m)
	e.advance(56 * time.Minute)
	m.pass(context.Background())
	if n := e.calls(); n != 1 {
		t.Fatalf("pass with no lease within the margin: %d calls, want 1", n)
	}
	e.live = true
	m.pass(context.Background())
	if n := e.calls(); n != 2 {
		t.Fatalf("pass with a lease within the margin: %d calls, want 2", n)
	}
	m.pass(context.Background())
	if n := e.calls(); n != 2 {
		t.Fatalf("pass with a fresh token: %d calls, want 2", n)
	}
	evs := e.audits()
	if !strings.HasPrefix(evs[len(evs)-1].Reason, "trigger=background ") {
		t.Fatalf("last audit = %q, want trigger=background", evs[len(evs)-1].Reason)
	}
}

func TestPassMaintenanceAfter7Days(t *testing.T) {
	e := newEnv()
	m := New(e.config())
	e.advance(Maintenance - time.Second)
	m.pass(context.Background())
	if n := e.calls(); n != 0 {
		t.Fatalf("pass before 7 days: %d calls, want 0", n)
	}
	e.advance(time.Second)
	m.pass(context.Background())
	if n := e.calls(); n != 1 {
		t.Fatalf("pass at 7 days: %d calls, want 1", n)
	}
	m.pass(context.Background())
	if n := e.calls(); n != 1 {
		t.Fatalf("second pass at 7 days: %d calls, want 1", n)
	}
	evs := e.audits()
	if len(evs) != 1 || !strings.HasPrefix(evs[0].Reason, "trigger=maintenance ") {
		t.Fatalf("audit = %q, want one trigger=maintenance", reasons(evs))
	}
	// The next maintenance counts from that renewal.
	e.advance(Maintenance - time.Second)
	m.pass(context.Background())
	if n := e.calls(); n != 1 {
		t.Fatalf("pass 7 days minus 1 s after a renewal: %d calls, want 1", n)
	}
}

func TestAuditRefreshNoValues(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, refreshToken string, now time.Time) (Result, error) {
		switch n {
		case 1:
			return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
		case 2:
			return Result{}, errors.New("refresh endpoint unreachable")
		default:
			return Result{}, &PermanentError{Status: 400, Code: "invalid_grant"}
		}
	}
	m := New(e.config())
	token(t, m)
	e.advance(time.Hour)
	m.Token(context.Background(), secretName)
	e.advance(5 * time.Second)
	m.Token(context.Background(), secretName)
	evs := e.audits()
	if len(evs) != 3 {
		t.Fatalf("audit = %q, want 3 events", reasons(evs))
	}
	wantAllow := "trigger=request rotated=yes expires=" + testNow.Add(time.Hour).Format(time.RFC3339)
	if evs[0].Decision != "allow" || evs[0].Reason != wantAllow {
		t.Fatalf("success audit = %q %q, want allow %q", evs[0].Decision, evs[0].Reason, wantAllow)
	}
	for _, ev := range evs {
		line := fmt.Sprintf("%+v", ev)
		if strings.Contains(line, "EXAMPLE-ACCESS") || strings.Contains(line, "EXAMPLE-REFRESH") {
			t.Fatalf("audit event carries a value: %s", line)
		}
		if ev.Event != "refresh" || ev.Secret != secretName {
			t.Fatalf("audit event = %+v, want refresh for %s", ev, secretName)
		}
	}
	if logs := e.logs.String(); logs == "" || strings.Contains(logs, "EXAMPLE-") {
		t.Fatalf("ErrorLog = %q, want failure lines without values", logs)
	}
}

// A rotation write that reached the disk but failed, then a repeat that
// finds the store changed, while the view still shows the old refresh
// token: the old token was spent by the first Exchange and is never sent
// again until the store shows another one.
func TestRotateStaleBurnsSentToken(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), RefreshToken: fmt.Sprintf("EXAMPLE-REFRESH-%d", n+1), Expires: now.Add(time.Hour)}, nil
	}
	cfg := e.config()
	rotates := 0
	cfg.Rotate = func(name, old, new string) error {
		rotates++
		if rotates == 1 {
			return errors.New("store saved, but syncing its directory failed")
		}
		return fmt.Errorf("secret %q: %w", name, state.ErrRotateStale)
	}
	e.live = true
	m := New(cfg)
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a failed write = %v, want ErrUnavailable", err)
	}
	e.advance(5 * time.Second)
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a stale repeat = %v, want ErrUnavailable", err)
	}
	for range 3 {
		e.advance(Maintenance)
		if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Token with a spent refresh token = %v, want ErrUnavailable", err)
		}
		m.pass(context.Background())
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d (sent %q), want 1", n, e.sent)
	}
	// The store now shows another refresh token: renewals resume with it.
	e.setRefresh("EXAMPLE-REFRESH-2")
	m.Token(context.Background(), secretName)
	if n := e.calls(); n != 2 || e.sent[1] != "EXAMPLE-REFRESH-2" {
		t.Fatalf("after the store changed: sent %q, want a second Exchange with EXAMPLE-REFRESH-2", e.sent)
	}
}

// Once the view shows the rotated token, the token it replaced is no
// longer this state's: a store that shows it again (restored behind serve
// without Forget) starts a new state that sends it.
func TestRotatedFromClearedOnceStored(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
	}
	m := New(e.config())
	token(t, m)
	token(t, m) // the view now shows EXAMPLE-REFRESH-2
	e.setRefresh("EXAMPLE-REFRESH-1")
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour)}, nil
	}
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token after the store went back = %q, want EXAMPLE-ACCESS-2", tok)
	}
	if e.sent[1] != "EXAMPLE-REFRESH-1" {
		t.Fatalf("renewal sent %q, want the stored EXAMPLE-REFRESH-1", e.sent[1])
	}
}

func TestAuditOnReasonChange(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		if n == 1 {
			return Result{}, errors.New("refresh endpoint unreachable")
		}
		return Result{AccessToken: "EXAMPLE-ACCESS-2", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
	}
	e.rotateErr = []error{errors.New("disk full"), errors.New("disk full")}
	m := New(e.config())
	for range 3 {
		m.Token(context.Background(), secretName)
		e.advance(5 * time.Minute)
	}
	m.Token(context.Background(), secretName)
	got := reasons(e.audits())
	want := []string{"deny transient", "deny rotate-write", "allow trigger=request rotated=yes"}
	if len(got) != len(want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Fatalf("audit = %q, want %q", got, want)
		}
	}
}

func TestPassRetriesHeldWrite(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
	}
	e.rotateErr = []error{errors.New("disk full")}
	m := New(e.config()) // no live lease
	m.Token(context.Background(), secretName)
	e.advance(5*time.Second - time.Nanosecond)
	m.pass(context.Background())
	if len(e.rotations) != 1 {
		t.Fatalf("rotations before retryAt = %d, want 1", len(e.rotations))
	}
	e.advance(time.Nanosecond)
	m.pass(context.Background())
	if len(e.rotations) != 2 || e.secrets[secretName].RefreshToken != "EXAMPLE-REFRESH-2" {
		t.Fatalf("rotations = %v, want the held write repeated by pass", e.rotations)
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
	if st := status(t, m); st.State != "ok" {
		t.Fatalf("State after pass stored the write = %q, want ok", st.State)
	}
}

// The margin cap counts the lifetime from the Exchange, not from when a
// held result was finally published.
func TestMarginCapFromExchangeTime(t *testing.T) {
	e := newEnv()
	e.secrets[secretName] = Entry{RefreshToken: "EXAMPLE-REFRESH-1", Profile: func() policy.Profile {
		p := testProfile()
		p.MarginText = "10m"
		return p
	}()}
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), RefreshToken: fmt.Sprintf("EXAMPLE-REFRESH-%d", n+1), Expires: now.Add(DefaultLifetime), Source: "default"}, nil
	}
	e.rotateErr = []error{errors.New("disk full")}
	m := New(e.config())
	m.Token(context.Background(), secretName)
	e.advance(5 * time.Second)
	token(t, m) // the held result is published now
	if st := status(t, m); !st.LastRefresh.Equal(testNow) {
		t.Fatalf("LastRefresh = %v, want the Exchange time %v", st.LastRefresh, testNow)
	}
	e.advance(5*time.Minute - 4*time.Second) // 1 s past half the lifetime after the Exchange
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token past half the lifetime = %q, want EXAMPLE-ACCESS-2", tok)
	}
}

// While the refresh token the state would send is spent, Token refuses
// with ErrUnavailable and Status says retrying with the fixed reason
// rotate-stale, not idle; a new stored token starts over as idle.
func TestStatusSpentIsRetrying(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), RefreshToken: fmt.Sprintf("EXAMPLE-REFRESH-%d", n+1), Expires: now.Add(time.Hour)}, nil
	}
	cfg := e.config()
	cfg.Rotate = func(name, old, new string) error {
		return fmt.Errorf("secret %q: %w", name, state.ErrRotateStale)
	}
	m := New(cfg)
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a stale rotation = %v, want ErrUnavailable", err)
	}
	if st := status(t, m); st.State != "retrying" || st.LastError != "rotate-stale" {
		t.Fatalf("Status while spent = %+v, want retrying with rotate-stale", st)
	}
	e.setRefresh("EXAMPLE-REFRESH-9")
	if st := status(t, m); st.State != "idle" || st.LastError != "" {
		t.Fatalf("Status after a new stored token = %+v, want idle with no error", st)
	}
}

func TestUnknownProviderCodeIsPermanent(t *testing.T) {
	const canary = "example_canary_code"
	e := newEnv()
	e.exchange = func(int, string, time.Time) (Result, error) {
		return Result{}, &PermanentError{Status: 400, Code: canary}
	}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrNeedsLogin) {
		t.Fatalf("Token = %v, want ErrNeedsLogin", err)
	}
	if st := status(t, m); st.State != "needs-login" || st.LastError != "permanent" {
		t.Fatalf("Status = %+v, want needs-login with permanent", st)
	}
	if got := reasons(e.audits()); len(got) != 1 || got[0] != "deny needs-login permanent" {
		t.Fatalf("audit = %q, want one deny needs-login permanent", got)
	}
	if strings.Contains(e.logs.String(), canary) {
		t.Fatalf("log carries the provider code: %q", e.logs.String())
	}
}

func TestForgetKeepsHeldRotation(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), RefreshToken: fmt.Sprintf("EXAMPLE-REFRESH-%d", n+1), Expires: now.Add(time.Hour)}, nil
	}
	e.rotateErr = []error{errors.New("disk full")}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a failed rotate write = %v, want ErrUnavailable", err)
	}
	// A profile replace forgets the secret; its stored refresh token is
	// still the one the endpoint already rotated away from.
	// The held result is from before the Forget: its rotation is still
	// written, its access token is not served, and the next exchange
	// sends the rotated refresh token.
	m.Forget(secretName)
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token after Forget = %q, want EXAMPLE-ACCESS-2 from a new exchange", tok)
	}
	want := [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	if len(e.rotations) < 2 || e.rotations[1] != want {
		t.Fatalf("rotations = %v, want a second %v", e.rotations, want)
	}
	if len(e.sent) != 2 || e.sent[0] != "EXAMPLE-REFRESH-1" || e.sent[1] != "EXAMPLE-REFRESH-2" {
		t.Fatalf("Exchange sent %v, want EXAMPLE-REFRESH-1 then EXAMPLE-REFRESH-2: the spent token was sent again", e.sent)
	}
}

// pendingExchange starts a Token whose first Exchange blocks until the
// returned release is called with that Exchange's answer; later Exchange
// calls answer at once with EXAMPLE-ACCESS-<n> and no rotation. It
// records the client ID of the profile of every Exchange call.
func pendingExchange(t *testing.T, e *env) (m *Manager, clients func() []string, release func(Result, error), result chan [2]any) {
	t.Helper()
	type answer struct {
		res Result
		err error
	}
	started := make(chan struct{})
	answers := make(chan answer)
	var mu sync.Mutex
	var ids []string
	cfg := e.config()
	exchange := cfg.Exchange
	cfg.Exchange = func(ctx context.Context, p policy.Profile, refreshToken string, now time.Time) (Result, error) {
		mu.Lock()
		ids = append(ids, p.ClientID)
		first := len(ids) == 1
		mu.Unlock()
		if first {
			e.mu.Lock()
			e.sent = append(e.sent, refreshToken)
			e.mu.Unlock()
			close(started)
			a := <-answers
			return a.res, a.err
		}
		return exchange(ctx, p, refreshToken, now)
	}
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour)}, nil
	}
	m = New(cfg)
	result = make(chan [2]any, 1)
	go func() {
		tok, err := m.Token(context.Background(), secretName)
		result <- [2]any{tok, err}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Exchange never called")
	}
	clients = func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), ids...)
	}
	return m, clients, func(r Result, err error) { answers <- answer{r, err} }, result
}

// changeProfile stores a profile with another client ID for the secret
// and forgets it, as ProfilePut does.
func changeProfile(e *env, m *Manager) {
	e.mu.Lock()
	en := e.secrets[secretName]
	en.Profile.ClientID = "example-client-2"
	e.secrets[secretName] = en
	e.mu.Unlock()
	m.Forget(secretName)
}

func TestProfileChangeDuringExchangeRefused(t *testing.T) {
	e := newEnv()
	m, clients, release, result := pendingExchange(t, e)
	changeProfile(e, m)
	release(Result{}, &PermanentError{Status: 401, Code: "invalid_client"})
	r := <-result
	if r[1] != nil || r[0] != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token = %v, %v; want EXAMPLE-ACCESS-2 from the new profile", r[0], r[1])
	}
	if got := clients(); len(got) != 2 || got[0] != "example-client" || got[1] != "example-client-2" {
		t.Fatalf("Exchange client IDs %v, want the old then the new profile", got)
	}
	if st := status(t, m); st.State != "ok" || st.LastError != "" {
		t.Fatalf("Status = %+v, want ok without an error", st)
	}
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("next Token = %q, want EXAMPLE-ACCESS-2", tok)
	}
}

func TestProfileChangeDuringExchangeTransient(t *testing.T) {
	e := newEnv()
	m, clients, release, result := pendingExchange(t, e)
	changeProfile(e, m)
	release(Result{}, errors.New("connection reset"))
	if r := <-result; r[1] != nil || r[0] != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token = %v, %v; want EXAMPLE-ACCESS-2 without a backoff", r[0], r[1])
	}
	if got := clients(); len(got) != 2 || got[1] != "example-client-2" {
		t.Fatalf("Exchange client IDs %v, want a second call with the new profile", got)
	}
}

func TestProfileChangeDuringExchangeRotated(t *testing.T) {
	e := newEnv()
	m, clients, release, result := pendingExchange(t, e)
	changeProfile(e, m)
	release(Result{AccessToken: "EXAMPLE-ACCESS-OLD", RefreshToken: "EXAMPLE-REFRESH-2", Expires: e.Now().Add(time.Hour)}, nil)
	r := <-result
	if r[1] != nil || r[0] != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token = %v, %v; want EXAMPLE-ACCESS-2, never the old result", r[0], r[1])
	}
	want := [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	e.mu.Lock()
	rotations, sent := append([][3]string(nil), e.rotations...), append([]string(nil), e.sent...)
	e.mu.Unlock()
	if len(rotations) != 1 || rotations[0] != want {
		t.Fatalf("rotations = %v, want %v", rotations, want)
	}
	if len(sent) != 2 || sent[1] != "EXAMPLE-REFRESH-2" {
		t.Fatalf("Exchange sent %v, want the rotated EXAMPLE-REFRESH-2 second", sent)
	}
	if got := clients(); len(got) != 2 || got[1] != "example-client-2" {
		t.Fatalf("Exchange client IDs %v, want a second call with the new profile", got)
	}
	if tok := token(t, m); tok == "EXAMPLE-ACCESS-OLD" {
		t.Fatal("the old access token is served")
	}
}

func TestForgetClearsNeedsLoginSameToken(t *testing.T) {
	e := newEnv()
	e.exchange = func(int, string, time.Time) (Result, error) {
		return Result{}, &PermanentError{Status: 400, Code: "invalid_grant"}
	}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrNeedsLogin) {
		t.Fatalf("Token = %v, want ErrNeedsLogin", err)
	}
	m.Forget(secretName)
	if st := status(t, m); st.State != "idle" || st.LastError != "" {
		t.Fatalf("Status after Forget = %+v, want idle", st)
	}
}

// A profile change after Rotate stored the rotated refresh token, but
// before the renewal applied it, detaches the state. Its waiters ask
// again: they get a current-profile token, and the spent refresh token is
// not sent a second time.
func TestProfileChangeAfterRotateStored(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		if n == 1 {
			return Result{AccessToken: "EXAMPLE-ACCESS-OLD", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
		}
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), Expires: now.Add(time.Hour)}, nil
	}
	var mu sync.Mutex
	var ids []string
	cfg := e.config()
	exchange := cfg.Exchange
	cfg.Exchange = func(ctx context.Context, p policy.Profile, refreshToken string, now time.Time) (Result, error) {
		mu.Lock()
		ids = append(ids, p.ClientID)
		mu.Unlock()
		return exchange(ctx, p, refreshToken, now)
	}
	stored, release := make(chan struct{}), make(chan struct{})
	rotate := cfg.Rotate
	cfg.Rotate = func(name, old, new string) error {
		err := rotate(name, old, new)
		close(stored)
		<-release
		return err
	}
	m := New(cfg)
	result := make(chan [2]any, 1)
	go func() {
		tok, err := m.Token(context.Background(), secretName)
		result <- [2]any{tok, err}
	}()
	select {
	case <-stored:
	case <-time.After(5 * time.Second):
		t.Fatal("Rotate never called")
	}
	changeProfile(e, m)
	close(release)
	if r := <-result; r[1] != nil || r[0] != "EXAMPLE-ACCESS-2" {
		t.Fatalf("Token = %v, %v; want EXAMPLE-ACCESS-2 from the new profile, never the old result", r[0], r[1])
	}
	e.mu.Lock()
	sent := append([]string(nil), e.sent...)
	e.mu.Unlock()
	if len(sent) != 2 || sent[0] != "EXAMPLE-REFRESH-1" || sent[1] != "EXAMPLE-REFRESH-2" {
		t.Fatalf("Exchange sent %v, want EXAMPLE-REFRESH-1 then EXAMPLE-REFRESH-2", sent)
	}
	mu.Lock()
	got := append([]string(nil), ids...)
	mu.Unlock()
	if len(got) != 2 || got[0] != "example-client" || got[1] != "example-client-2" {
		t.Fatalf("Exchange client IDs %v, want the old then the new profile", got)
	}
	if tok := token(t, m); tok != "EXAMPLE-ACCESS-2" {
		t.Fatalf("next Token = %q, want EXAMPLE-ACCESS-2", tok)
	}
}

// An obsolete rotation write that failed and later succeeds clears the
// failure: Status stops saying retrying, and the next failure starts the
// backoff from the minimum again.
func TestObsoleteHeldWriteRecoveryClearsFailure(t *testing.T) {
	e := newEnv()
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		if n == 1 {
			return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
		}
		return Result{}, errors.New("connection reset")
	}
	e.rotateErr = []error{errors.New("disk full"), errors.New("disk full")}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a failed rotate write = %v, want ErrUnavailable", err)
	}
	m.Forget(secretName)
	// The held write, now obsolete, fails again.
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a second failed rotate write = %v, want ErrUnavailable", err)
	}
	if st := status(t, m); st.State != "retrying" || st.LastError != "rotate-write" {
		t.Fatalf("Status after the obsolete write failed = %+v, want retrying with rotate-write", st)
	}
	e.advance(minWait)
	m.pass(context.Background())
	if st := status(t, m); st.State != "idle" || st.LastError != "" {
		t.Fatalf("Status after the obsolete write succeeded = %+v, want idle without an error", st)
	}
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a transient failure = %v, want ErrUnavailable", err)
	}
	if want := fmt.Sprintf("retry in %v", minWait); !strings.Contains(e.logs.String(), "transient failure, "+want) {
		t.Fatalf("log = %q, want a transient failure with %s", e.logs.String(), want)
	}
}

// A caller whose context ended does not ask again after an obsolete
// renewal, so it never starts another Exchange.
func TestAwaitObsoleteHonorsCancel(t *testing.T) {
	m := New(newEnv().config())
	f := &flight{done: make(chan struct{}), obsolete: true}
	close(f.done)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 20 {
		tok, err, again := m.await(ctx, f)
		if again || tok != "" || !errors.Is(err, context.Canceled) {
			t.Fatalf("await = %q, %v, again=%v; want context.Canceled and no retry", tok, err, again)
		}
	}
}

// A caller that cancels while its retry after an obsolete renewal waits
// for the store lookup does not start another Exchange.
func TestRetryAdmissionHonorsCancel(t *testing.T) {
	e := newEnv()
	cfg := e.config()
	secrets := cfg.Secrets
	var armed atomic.Bool
	paused := make(chan struct{})
	resume := make(chan struct{})
	cfg.Secret = func(name string) (Entry, bool) {
		if armed.CompareAndSwap(true, false) {
			close(paused)
			<-resume
		}
		en, ok := secrets()[name]
		return en, ok
	}
	started := make(chan struct{})
	answer := make(chan struct{})
	var first atomic.Bool
	first.Store(true)
	exchange := cfg.Exchange
	cfg.Exchange = func(ctx context.Context, p policy.Profile, refreshToken string, now time.Time) (Result, error) {
		res, err := exchange(ctx, p, refreshToken, now)
		if first.CompareAndSwap(true, false) {
			close(started)
			<-answer
		}
		return res, err
	}
	m := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := m.Token(ctx, secretName)
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("Exchange never called")
	}
	e.setRefresh("EXAMPLE-REFRESH-9")
	m.Forget(secretName)
	armed.Store(true)
	close(answer)
	select {
	case <-paused:
	case <-time.After(5 * time.Second):
		t.Fatal("retry never looked up the secret")
	}
	cancel()
	close(resume)
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("Token = %v, want context.Canceled", err)
	}
	// start sets the flight under the lock before Token returns, so a
	// renewal started by the cancelled caller is visible here.
	m.mu.Lock()
	var f *flight
	if st := m.states[secretName]; st != nil {
		f = st.flight
	}
	m.mu.Unlock()
	if f != nil {
		<-f.done
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1: a cancelled caller started a renewal", n)
	}
}

// TestCloseWaitsForRotation holds an Exchange that rotates the refresh
// token, starts Close, and checks that Close returns only after the
// rotation was stored, that the waiting caller still gets its token, and
// that no renewal starts once Close has begun.
func TestCloseWaitsForRotation(t *testing.T) {
	e := newEnv()
	entered := make(chan struct{})
	release := make(chan struct{})
	e.exchange = func(n int, _ string, now time.Time) (Result, error) {
		if n == 1 {
			close(entered)
			<-release
		}
		return Result{AccessToken: fmt.Sprintf("EXAMPLE-ACCESS-%d", n), RefreshToken: fmt.Sprintf("EXAMPLE-REFRESH-%d", n+1), Expires: now.Add(time.Hour)}, nil
	}
	closed := make(chan struct{})
	var closedAtRotate atomic.Bool
	cfg := e.config()
	rotate := cfg.Rotate
	cfg.Rotate = func(name, old, new string) error {
		select {
		case <-closed:
			closedAtRotate.Store(true)
		default:
		}
		return rotate(name, old, new)
	}
	m := New(cfg)
	got := make(chan string, 1)
	go func() {
		tok, err := m.Token(context.Background(), secretName)
		if err != nil {
			t.Errorf("Token: %v", err)
		}
		got <- tok
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Exchange never called")
	}
	go func() {
		m.Close()
		close(closed)
	}()
	// Wait until Close has begun: from then on no renewal starts.
	deadline := time.Now().Add(5 * time.Second)
	for !m.closing() {
		if time.Now().After(deadline) {
			t.Fatal("Close never began")
		}
		runtime.Gosched()
	}
	if _, err := m.Token(context.Background(), "example-other"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("Token of an unknown secret after Close = %v, want ErrNoSecret", err)
	}
	select {
	case <-closed:
		t.Fatal("Close returned while the Exchange was held")
	default:
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the renewal finished")
	}
	if closedAtRotate.Load() {
		t.Fatal("Close returned before Rotate ran")
	}
	e.mu.Lock()
	rotations := append([][3]string(nil), e.rotations...)
	stored := e.secrets[secretName].RefreshToken
	e.mu.Unlock()
	if len(rotations) != 1 || rotations[0] != [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"} || stored != "EXAMPLE-REFRESH-2" {
		t.Fatalf("rotations %v, stored %q; want one rotation to EXAMPLE-REFRESH-2", rotations, stored)
	}
	if tok := <-got; tok != "EXAMPLE-ACCESS-1" {
		t.Fatalf("waiting caller got %q, want EXAMPLE-ACCESS-1", tok)
	}
	// After Close, a secret that needs a renewal gets ErrUnavailable and
	// nothing is sent to the endpoint.
	m.Stale(secretName, "EXAMPLE-ACCESS-1")
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after Close = %v, want ErrUnavailable", err)
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
	m.Close() // a second Close returns at once
}

// TestCloseWritesHeldRotation: a rotation whose write failed before Close
// is written once during Close, with the held old/new pair, and no
// Exchange runs again.
func TestCloseWritesHeldRotation(t *testing.T) {
	e := newEnv()
	e.exchange = func(_ int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
	}
	e.rotateErr = []error{errors.New("disk full")}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token after a failed rotate write = %v, want ErrUnavailable", err)
	}
	e.mu.Lock()
	before := len(e.rotations)
	e.mu.Unlock()
	if before != 1 {
		t.Fatalf("rotations before Close = %d, want 1", before)
	}
	m.Close()
	want := [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	e.mu.Lock()
	rotations := append([][3]string(nil), e.rotations...)
	e.mu.Unlock()
	if len(rotations) != 2 || rotations[1] != want {
		t.Fatalf("rotations = %v, want one write during Close with %v", rotations, want)
	}
	if n := e.calls(); n != 1 {
		t.Fatalf("Exchange calls = %d, want 1", n)
	}
	if st := status(t, m); st.State != "ok" {
		t.Fatalf("State after the final write = %q, want ok", st.State)
	}
}

// TestCloseSkipsDiscardedHeldRotation: a rotation discarded by a profile
// replacement is not written by Close, while another held rotation of the
// same Manager is written once.
func TestCloseSkipsDiscardedHeldRotation(t *testing.T) {
	const discarded = "example-discarded"
	e := newEnv()
	e.mu.Lock()
	e.secrets[discarded] = Entry{RefreshToken: "EXAMPLE-REFRESH-D1", Profile: testProfile()}
	e.mu.Unlock()
	e.exchange = func(_ int, refresh string, now time.Time) (Result, error) {
		switch refresh {
		case "EXAMPLE-REFRESH-1":
			return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
		case "EXAMPLE-REFRESH-D1":
			return Result{AccessToken: "EXAMPLE-ACCESS-D1", RefreshToken: "EXAMPLE-REFRESH-D2", Expires: now.Add(time.Hour)}, nil
		}
		return Result{}, fmt.Errorf("unexpected refresh token")
	}
	e.rotateErr = []error{errors.New("disk full"), errors.New("disk full")}
	m := New(e.config())
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token of %s = %v, want ErrUnavailable", secretName, err)
	}
	if _, err := m.Token(context.Background(), discarded); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Token of %s = %v, want ErrUnavailable", discarded, err)
	}
	// The owner loads another login for the discarded secret before Close.
	e.mu.Lock()
	en := e.secrets[discarded]
	en.RefreshToken = "EXAMPLE-REFRESH-D9"
	e.secrets[discarded] = en
	e.mu.Unlock()
	m.Forget(discarded)
	e.mu.Lock()
	before := len(e.rotations)
	e.mu.Unlock()
	m.Close()
	want := [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	e.mu.Lock()
	rotations := append([][3]string(nil), e.rotations...)
	e.mu.Unlock()
	if len(rotations) != before+1 || rotations[before] != want {
		t.Fatalf("rotations = %v, want the held write of %s after the two failed writes", rotations, secretName)
	}
	for _, r := range rotations[before:] {
		if r[0] == discarded {
			t.Fatalf("Close wrote a rotation of the discarded profile: %v", rotations)
		}
	}
}

// TestCloseWritesHeldAfterActiveFlightOnce: Close waits for a retry flight
// that fails its write, then writes the remaining held rotation once. A
// second Close does not write it again.
func TestCloseWritesHeldAfterActiveFlightOnce(t *testing.T) {
	e := newEnv()
	e.exchange = func(_ int, _ string, now time.Time) (Result, error) {
		return Result{AccessToken: "EXAMPLE-ACCESS-1", RefreshToken: "EXAMPLE-REFRESH-2", Expires: now.Add(time.Hour)}, nil
	}
	e.rotateErr = []error{errors.New("disk full"), errors.New("disk full")}
	cfg := e.config()
	rotate := cfg.Rotate
	var calls atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	cfg.Rotate = func(name, old, new string) error {
		if calls.Add(1) == 2 {
			close(entered)
			<-release
		}
		return rotate(name, old, new)
	}
	m := New(cfg)
	if _, err := m.Token(context.Background(), secretName); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first Token = %v, want ErrUnavailable", err)
	}
	e.advance(minWait)
	retry := make(chan error, 1)
	go func() {
		_, err := m.Token(context.Background(), secretName)
		retry <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry write never started")
	}
	closed := make(chan struct{})
	go func() {
		m.Close()
		close(closed)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !m.closing() {
		if time.Now().After(deadline) {
			t.Fatal("Close never began")
		}
		runtime.Gosched()
	}
	select {
	case <-closed:
		t.Fatal("Close returned while the retry flight was held")
	default:
	}
	e.mu.Lock()
	before := len(e.rotations)
	e.mu.Unlock()
	if before != 1 {
		t.Fatalf("rotations before the retry wrote = %d, want 1", before)
	}
	close(release)
	if err := <-retry; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("retry Token = %v, want ErrUnavailable", err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return after the retry flight")
	}
	want := [3]string{secretName, "EXAMPLE-REFRESH-1", "EXAMPLE-REFRESH-2"}
	e.mu.Lock()
	rotations := append([][3]string(nil), e.rotations...)
	e.mu.Unlock()
	if len(rotations) != 3 || rotations[2] != want {
		t.Fatalf("rotations = %v, want exactly one final write with %v", rotations, want)
	}
	m.Close()
	e.mu.Lock()
	again := len(e.rotations)
	e.mu.Unlock()
	if again != 3 {
		t.Fatalf("rotations after a second Close = %d, want 3", again)
	}
}
