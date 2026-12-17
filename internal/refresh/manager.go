// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package refresh

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dantoac/credenza/v4/internal/audit"
	"github.com/dantoac/credenza/v4/internal/policy"
	"github.com/dantoac/credenza/v4/internal/state"
	"github.com/dantoac/credenza/v4/internal/store"
)

var (
	// ErrNeedsLogin is returned for a secret whose refresh token the
	// endpoint refused for good; the owner must load a new login.
	ErrNeedsLogin = errors.New("needs a new login")
	// ErrUnavailable is returned when there is no usable access token and
	// the last renewal failed; a later call retries.
	ErrUnavailable = errors.New("renewal failed; retrying")
	// ErrNoSecret is returned for a name that is not a usable secret.
	ErrNoSecret = errors.New("no such secret")
)

const (
	// StaleInterval is the least time between two accepted Stale marks of
	// one secret: at most one renewal per upstream 401 every 30 seconds.
	StaleInterval = 30 * time.Second
	// Maintenance is how long a secret with no live session goes without
	// a renewal before the background pass renews it anyway, so the
	// refresh token does not lapse from disuse.
	Maintenance = 7 * 24 * time.Hour
)

const (
	passEvery       = 30 * time.Second
	minWait         = 5 * time.Second
	maxWait         = 5 * time.Minute
	exchangeTimeout = 30 * time.Second
)

// Entry is a renewable secret as the Manager needs it.
type Entry struct {
	RefreshToken string
	Profile      policy.Profile
}

// Entries returns the renewable secrets of d by name. Each profile is a
// copy the caller may keep.
func Entries(d *store.Data) map[string]Entry {
	out := map[string]Entry{}
	if d == nil {
		return out
	}
	for name := range d.Secrets {
		if e, ok := EntryOf(d, name); ok {
			out[name] = e
		}
	}
	return out
}

// EntryOf returns the renewable secret name of d, false when d has no
// such renewable secret or its profile is missing. The profile is a copy
// the caller may keep.
func EntryOf(d *store.Data, name string) (Entry, bool) {
	if d == nil {
		return Entry{}, false
	}
	s, ok := d.Secrets[name]
	if !ok || !s.Renewable() {
		return Entry{}, false
	}
	p, ok := d.ProfileOf(s.Profile)
	if !ok {
		return Entry{}, false
	}
	p.Extra = maps.Clone(p.Extra)
	p.Lifetime = slices.Clone(p.Lifetime)
	p.Meta = slices.Clone(p.Meta)
	return Entry{RefreshToken: s.RefreshToken, Profile: p}, true
}

// Config is what a Manager needs from the rest of serve.
type Config struct {
	// Secrets returns the renewable secrets of the current store view.
	// It is called with the Manager's lock held, so the views it sees
	// move only forward; it must not call back into the Manager.
	Secrets func() map[string]Entry
	// Secret returns one renewable secret of the current store view, with
	// the same locking rules as Secrets. Token and Status use it when set,
	// so the per-request path does not build the whole map; nil falls
	// back to Secrets.
	Secret func(name string) (Entry, bool)
	// Rotate stores new as the refresh token of name if old is still the
	// stored one; it returns state.ErrRotateStale otherwise.
	Rotate func(name, old, new string) error
	// Live reports whether some live session holds a token for name; nil
	// is never.
	Live func(name string) bool
	// Audit records a refresh event; nil records nothing. A failed write
	// is for Audit to report: the renewal goes on.
	Audit func(audit.Event)
	// Exchange renews an access token; nil is Exchange with one client
	// from NewHTTPClient.
	Exchange func(ctx context.Context, p policy.Profile, refreshToken string, now time.Time) (Result, error)
	// Now is the clock of every rule; nil is time.Now.
	Now func() time.Time
	// ErrorLog receives renewal failures, never a value; nil is stderr.
	ErrorLog *log.Logger
}

// Status is what the Manager knows of one renewable secret, without values.
type Status struct {
	// State is "idle" (no access token in memory), "ok", "retrying" or
	// "needs-login".
	State                string
	Expires, LastRefresh time.Time
	// LastError is "transient", "rotate-write", "rotate-stale" (a renewal
	// result was dropped and its refresh token is not sent again) or the
	// code of a permanent refusal ("permanent" when the endpoint gave
	// none); never a value.
	LastError string
}

// Manager keeps the access token of every renewable secret in memory and
// renews it as the renewer rules say. It is safe for concurrent use.
type Manager struct {
	cfg     Config
	started time.Time

	mu      sync.Mutex
	closeMu sync.Mutex // serializes Close, so a held rotation is written once
	states  map[string]*secretState
	// closed is set by Close: no renewal starts after it. Changed only
	// with mu held.
	closed bool
	// flights counts the renewals in progress, Rotate and audit included.
	// Add is called only with mu held and closed false, so no Add follows
	// the Wait in Close.
	flights sync.WaitGroup

	// waits counts the callers that waited on a renewal; tests read it.
	waits atomic.Int64
}

// secretState is the in-memory state of one secret. Its fields change
// only with Manager.mu held.
type secretState struct {
	refresh     string // refresh token this state belongs to and sends
	rotatedFrom string // refresh token replaced by the last rotation, until the view shows refresh
	burned      string // refresh token sent in a renewal whose result was dropped; never sent again

	access      string
	expires     time.Time
	lastRefresh time.Time

	stale     bool
	lastStale time.Time

	needsLogin bool
	lastError  string

	failing    bool   // inside a run of failures
	failReason string // reason last audited in this run: "transient" or "rotate-write"
	wait       time.Duration
	retryAt    time.Time
	held       *renewal // renewed, but its rotated refresh token is not stored yet

	// gen counts the Forgets that kept this state. A renewal, or a held
	// result, of an earlier gen predates a profile change: its rotation is
	// still stored, but its access token and its errors are not used.
	gen int
	// detached marks a state a Forget dropped from the Manager: the
	// outcome of its renewal in flight, if any, is never served.
	detached bool

	flight *flight
}

// flight is a renewal in progress; its result is set before done closes.
type flight struct {
	done chan struct{}
	tok  string
	err  error
	// obsolete marks a renewal whose outcome was dropped by a Forget
	// meanwhile: waiters ask again.
	obsolete bool
}

func (f *flight) wait(ctx context.Context) (string, error) {
	select {
	case <-f.done:
		return f.tok, f.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// renewal is a successful Exchange and when it was made.
type renewal struct {
	res Result
	at  time.Time
	gen int // the state's gen when the Exchange started
}

// job is what one renewal works from, read under the lock when it starts.
type job struct {
	name, refresh, trigger string
	profile                policy.Profile
	held                   *renewal
	gen                    int
}

// New returns a Manager. Its maintenance clock starts now.
func New(cfg Config) *Manager {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ErrorLog == nil {
		cfg.ErrorLog = log.New(os.Stderr, "", log.LstdFlags)
	}
	if cfg.Exchange == nil {
		hc := NewHTTPClient()
		cfg.Exchange = func(ctx context.Context, p policy.Profile, refreshToken string, now time.Time) (Result, error) {
			return Exchange(ctx, hc, p, refreshToken, now)
		}
	}
	return &Manager{cfg: cfg, started: cfg.Now(), states: map[string]*secretState{}}
}

// Token returns the access token of name, renewing it first when there
// is none, it is within the profile's margin of its expiry or it was
// marked stale. Callers that arrive during a renewal wait for it, or
// until ctx ends; the renewal itself runs with its own timeout, and a
// caller whose ctx has ended does not start one. A renewal
// made obsolete by a Forget meanwhile is followed by another, a few times
// at most.
func (m *Manager) Token(ctx context.Context, name string) (string, error) {
	for range maxObsolete {
		tok, err, again := m.token(ctx, name)
		if !again {
			return tok, err
		}
	}
	return "", ErrUnavailable
}

// maxObsolete bounds the renewals one Token call starts or waits for.
const maxObsolete = 3

// token is one attempt of Token; again reports an obsolete renewal.
func (m *Manager) token(ctx context.Context, name string) (string, error, bool) {
	m.mu.Lock()
	e, ok := m.entry(name)
	if !ok {
		m.mu.Unlock()
		return "", ErrNoSecret, false
	}
	st := m.stateFor(name, e)
	if f := st.flight; f != nil {
		m.mu.Unlock()
		return m.await(ctx, f)
	}
	now := m.cfg.Now()
	switch {
	case st.needsLogin:
		m.mu.Unlock()
		return "", ErrNeedsLogin, false
	case st.fresh(now, e.Profile.Margin()):
		tok := st.access
		m.mu.Unlock()
		return tok, nil, false
	case now.Before(st.retryAt):
		tok, err := st.current(now)
		m.mu.Unlock()
		return tok, err, false
	case st.spent():
		m.mu.Unlock()
		return "", ErrUnavailable, false
	}
	// A caller that left, possibly while this attempt waited for the
	// lock or the store, does not start a renewal.
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return "", err, false
	}
	// A closed Manager starts no renewal.
	if m.closed {
		m.mu.Unlock()
		return "", ErrUnavailable, false
	}
	trigger := "request"
	if st.stale {
		trigger = "stale"
	}
	f := m.start(name, st, e, trigger)
	m.mu.Unlock()
	return m.await(ctx, f)
}

// entry returns the renewable secret name of the current store view.
// m.mu must be held.
func (m *Manager) entry(name string) (Entry, bool) {
	if m.cfg.Secret != nil {
		return m.cfg.Secret(name)
	}
	e, ok := m.cfg.Secrets()[name]
	return e, ok
}

// await waits for the renewal f, or until ctx ends; again reports that
// f ended obsolete.
func (m *Manager) await(ctx context.Context, f *flight) (string, error, bool) {
	m.waits.Add(1)
	tok, err := f.wait(ctx)
	select {
	case <-f.done:
		if f.obsolete {
			// A caller that left does not start another renewal.
			if cerr := ctx.Err(); cerr != nil {
				return "", cerr, false
			}
			return "", nil, true
		}
	default:
	}
	return tok, err, false
}

// Stale marks the access token of name as expired when used is the
// current one and no mark was accepted in the last StaleInterval, so the
// next Token renews. Call it after the upstream refused used with 401.
func (m *Manager) Stale(name, used string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[name]
	if !ok || used == "" || st.access == "" || subtle.ConstantTimeCompare([]byte(used), []byte(st.access)) != 1 {
		return
	}
	now := m.cfg.Now()
	if !st.lastStale.IsZero() && now.Sub(st.lastStale) < StaleInterval {
		return
	}
	st.stale, st.lastStale = true, now
}

// Forget drops what the Manager knows of name. Call it when the secret
// is replaced or removed, or its profile changes. A renewal in flight
// finishes on the dropped state and does not touch the new one; it ends
// obsolete, so its waiters ask again and never get its access token. A
// state is dropped when it has no renewal in flight, held rotation or
// spent token, or when the store holds another refresh token or none: the
// one its renewal rotated to, already written, or a new login.
//
// When the store still holds the refresh token the state sends and the
// state has a renewal in flight, a held rotation or a spent token, only
// the access token, the backoff and the needs-login state are dropped: the
// endpoint has already seen that refresh token, so the flight, the held
// result and the spent mark stay. The state's gen moves on: when that
// flight or held result completes, a rotated refresh token is still
// stored, but its access token is not published and its errors set
// neither needs-login nor a backoff, so the next Token exchanges with the
// current profile and the current stored refresh token.
func (m *Manager) Forget(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[name]
	if !ok {
		return
	}
	e, ok := m.entry(name)
	if !ok || e.RefreshToken != st.refresh || (st.flight == nil && st.held == nil && !st.spent()) {
		st.detached = true
		delete(m.states, name)
		return
	}
	st.access, st.expires, st.stale = "", time.Time{}, false
	st.needsLogin, st.lastError = false, ""
	st.failing, st.failReason, st.wait, st.retryAt = false, "", 0, time.Time{}
	st.gen++
}

// Status returns the state of the renewable secret name, false when the
// store has no such renewable secret.
func (m *Manager) Status(name string) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entry(name)
	if !ok {
		return Status{}, false
	}
	st := m.stateFor(name, e)
	s := Status{State: "idle", Expires: st.expires, LastRefresh: st.lastRefresh, LastError: st.lastError}
	switch {
	case st.needsLogin:
		s.State = "needs-login"
	case st.spent():
		// Token refuses until the store shows another refresh token.
		s.State, s.LastError = "retrying", "rotate-stale"
	case st.failing:
		s.State = "retrying"
	case st.access != "":
		s.State = "ok"
	}
	return s, true
}

// Run makes a background pass every 30 seconds until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(passEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.pass(ctx)
		}
	}
}

// pass renews, one after another, every secret that is not waiting for a
// login or a retry and either has a renewal held for its rotation write,
// has a live session and no fresh token, or went Maintenance without a
// renewal. It also drops the state of secrets the store no longer has.
func (m *Manager) pass(ctx context.Context) {
	m.mu.Lock()
	entries := m.cfg.Secrets()
	for name, st := range m.states {
		if _, ok := entries[name]; !ok && st.flight == nil {
			delete(m.states, name)
		}
	}
	m.mu.Unlock()
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		if ctx.Err() != nil {
			return
		}
		live := m.cfg.Live != nil && m.cfg.Live(name)
		m.mu.Lock()
		// Read the store again: an earlier renewal of this pass may have
		// taken long enough for this secret to rotate meanwhile.
		e, ok := m.entry(name)
		if !ok {
			m.mu.Unlock()
			continue
		}
		st := m.stateFor(name, e)
		now := m.cfg.Now()
		trigger := ""
		switch {
		case st.flight != nil, st.needsLogin, now.Before(st.retryAt), st.spent():
		case st.held != nil, live && !st.fresh(now, e.Profile.Margin()):
			trigger = "background"
		case !live:
			since := st.lastRefresh
			if since.IsZero() {
				since = m.started
			}
			if now.Sub(since) >= Maintenance {
				trigger = "maintenance"
			}
		}
		if trigger == "" || m.closed {
			m.mu.Unlock()
			continue
		}
		f := m.start(name, st, e, trigger)
		m.mu.Unlock()
		f.wait(ctx)
	}
}

// stateFor returns the state of name. It is a new one when there is none,
// or when no renewal is in flight and the store holds a refresh token
// this state neither sends nor rotated away from (the owner loaded
// another login). Once the store shows the token this state sends, the
// token it rotated away from stops counting as its own. m.mu must be
// held.
func (m *Manager) stateFor(name string, e Entry) *secretState {
	st := m.states[name]
	switch {
	case st == nil:
	case st.flight != nil:
		return st
	case e.RefreshToken == st.refresh:
		st.rotatedFrom = ""
		return st
	case st.rotatedFrom != "" && e.RefreshToken == st.rotatedFrom:
		return st
	}
	st = &secretState{refresh: e.RefreshToken}
	m.states[name] = st
	return st
}

// fresh reports whether the access token is usable without a renewal:
// present, not marked stale, and further than margin from its expiry. A
// margin as long as the token's whole lifetime, counted from its
// Exchange, is cut to half of it, so a short-lived token is not renewed
// on every call.
func (st *secretState) fresh(now time.Time, margin time.Duration) bool {
	if st.access == "" || st.stale {
		return false
	}
	if life := st.expires.Sub(st.lastRefresh); margin >= life {
		margin = life / 2
	}
	return now.Before(st.expires.Add(-margin))
}

// current returns the access token while it has not expired, else
// ErrUnavailable.
func (st *secretState) current(now time.Time) (string, error) {
	if st.access != "" && now.Before(st.expires) {
		return st.access, nil
	}
	return "", ErrUnavailable
}

// spent reports whether the refresh token this state would send was
// already sent in a renewal whose result had to be dropped: sending it
// again could look like reuse to the endpoint and end the login.
func (st *secretState) spent() bool {
	return st.held == nil && st.burned != "" && st.burned == st.refresh
}

// start begins a renewal of name in its own goroutine. m.mu must be held
// and m.closed false.
func (m *Manager) start(name string, st *secretState, e Entry, trigger string) *flight {
	f := &flight{done: make(chan struct{})}
	st.flight = f
	m.flights.Add(1)
	go func() {
		defer m.flights.Done()
		m.renew(st, f, job{name: name, refresh: st.refresh, trigger: trigger, profile: e.Profile, held: st.held, gen: st.gen})
	}()
	return f
}

// Close stops new renewals and waits for the ones in progress to finish:
// their Exchange, their Rotate and their audit event. It then writes
// every held rotation whose renewal has ended, so a refresh token the
// endpoint has seen is not lost with its rotation unwritten. Call it when
// serve stops, before the audit log closes. Callers need not have
// returned: a request still running may call Token during or after
// Close. The wait is bounded by the Exchange timeout plus one Rotate for
// an in-progress renewal, and one Rotate for each held rotation written
// at the end. After Close, Token and Status keep working: a Token that
// finds a renewal in progress waits for it and gets its result, a Token
// that would start a renewal returns ErrUnavailable, and the background
// pass starts none. Calling Close again returns once the renewals in
// progress and the final writes are done.
func (m *Manager) Close() {
	m.closeMu.Lock()
	defer m.closeMu.Unlock()
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.flights.Wait()
	m.flushHeld()
}

// flushHeld writes, one at a time, every rotation held by a state whose
// renewal has ended. Close has already waited for the flights and set
// closed, so no new renewal starts; a state is claimed as a flight so a
// waiting Token sees the write. The outcome goes through apply, as the
// retry path does: a result from a replaced profile is stored but its
// access token is not published, and a failed write is logged.
func (m *Manager) flushHeld() {
	type pending struct {
		name string
		st   *secretState
		e    Entry
	}
	m.mu.Lock()
	var todo []pending
	for name, st := range m.states {
		if st.held == nil || st.flight != nil || st.detached {
			continue
		}
		e, ok := m.entry(name)
		if !ok {
			continue
		}
		todo = append(todo, pending{name: name, st: st, e: e})
	}
	m.mu.Unlock()
	for _, p := range todo {
		m.mu.Lock()
		if p.st.detached || p.st.held == nil || p.st.flight != nil || m.states[p.name] != p.st {
			m.mu.Unlock()
			continue
		}
		f := &flight{done: make(chan struct{})}
		p.st.flight = f
		j := job{name: p.name, refresh: p.st.refresh, trigger: "shutdown", profile: p.e.Profile, held: p.st.held, gen: p.st.gen}
		m.mu.Unlock()
		m.renew(p.st, f, j)
	}
}

// closing reports whether Close has been called; tests read it.
func (m *Manager) closing() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

// renew runs one renewal: Exchange (unless a result is held), then
// Rotate when the refresh token rotated, then the outcome is applied. The
// log line and the audit event are written outside the lock, before the
// waiters are released.
func (m *Manager) renew(st *secretState, f *flight, j job) {
	got, err := j.held, error(nil)
	if got == nil {
		at := m.cfg.Now()
		ctx, cancel := context.WithTimeout(context.Background(), exchangeTimeout)
		r, xerr := m.cfg.Exchange(ctx, j.profile, j.refresh, at)
		cancel()
		if xerr != nil {
			err = xerr
		} else {
			got = &renewal{res: r, at: at, gen: j.gen}
		}
	}
	rotateFailed := false
	if err == nil && got.res.RefreshToken != "" {
		if m.cfg.Rotate == nil {
			err = errors.New("no rotate function")
		} else {
			err = m.cfg.Rotate(j.name, j.refresh, got.res.RefreshToken)
		}
		rotateFailed = err != nil
	}

	m.mu.Lock()
	ev, msg := m.apply(st, j, got, err, rotateFailed)
	st.flight = nil
	m.mu.Unlock()
	if msg != "" {
		m.cfg.ErrorLog.Print(msg)
	}
	if ev != nil && m.cfg.Audit != nil {
		m.cfg.Audit(*ev)
	}
	close(f.done)
}

// apply records the outcome of a renewal in st, sets what waiters get in
// st.flight and returns the audit event and the ErrorLog line to write,
// if any. m.mu must be held.
func (m *Manager) apply(st *secretState, j job, got *renewal, err error, rotateFailed bool) (*audit.Event, string) {
	f := st.flight
	now := m.cfg.Now()
	ev := &audit.Event{Event: "refresh", Secret: j.name}
	var perm *PermanentError
	// A renewal from before a Forget that kept st: its result or error
	// belongs to a replaced profile. A failed rotation write is about the
	// store, not the profile: it is held (still obsolete) and retried as
	// usual, and a stale write drops the result as usual. On a detached
	// state nothing is held or retried: every outcome is obsolete.
	obsolete := st.detached || j.gen != st.gen || (got != nil && got.gen != st.gen)
	switch {
	case obsolete && err == nil:
		rotated := "no"
		if got.res.RefreshToken != "" {
			// Stored by Rotate: the state sends it from now on.
			rotated = "yes"
			st.rotatedFrom, st.refresh = j.refresh, got.res.RefreshToken
		}
		// Any failure left is of this result's earlier rotation write.
		st.held, st.burned, st.lastError = nil, "", ""
		st.failing, st.failReason, st.wait, st.retryAt = false, "", 0, time.Time{}
		f.obsolete = true
		ev.Decision = "allow"
		ev.Reason = fmt.Sprintf("trigger=%s rotated=%s result=discarded", j.trigger, rotated)
		return ev, fmt.Sprintf("credenza: refresh: secret %s changed during a renewal; access token discarded, rotated=%s", j.name, rotated)

	case obsolete && (!rotateFailed || st.detached):
		// An error of the exchange: not the current profile's. Or any
		// error of a dropped state, which nothing reads again.
		f.obsolete = true
		return nil, fmt.Sprintf("credenza: refresh: secret %s changed during a renewal; its failure is ignored", j.name)

	case err == nil:
		rotated := "no"
		if got.res.RefreshToken != "" {
			rotated = "yes"
			st.rotatedFrom, st.refresh = j.refresh, got.res.RefreshToken
		}
		st.access, st.expires, st.lastRefresh = got.res.AccessToken, got.res.Expires, got.at
		st.stale, st.held, st.burned = false, nil, ""
		st.failing, st.failReason, st.wait, st.retryAt = false, "", 0, time.Time{}
		f.tok, f.err = st.current(now)
		ev.Decision = "allow"
		ev.Reason = fmt.Sprintf("trigger=%s rotated=%s expires=%s", j.trigger, rotated, got.res.Expires.UTC().Format(time.RFC3339))
		return ev, ""

	case rotateFailed && errors.Is(err, state.ErrRotateStale):
		// The stored secret changed while renewing: drop the result. The
		// endpoint has seen the refresh token that was sent; it is not
		// sent again, whatever the view still shows.
		st.burned, st.rotatedFrom = j.refresh, ""
		st.access, st.expires, st.stale, st.held = "", time.Time{}, false, nil
		st.failing, st.failReason, st.wait, st.retryAt = false, "", 0, time.Time{}
		f.err = ErrUnavailable
		return nil, fmt.Sprintf("credenza: refresh: secret %s changed during a renewal; result dropped, waiting for the stored refresh token", j.name)

	case errors.As(err, &perm):
		code := localCode(perm.Code)
		st.needsLogin, st.lastError = true, code
		st.access, st.expires, st.stale, st.held = "", time.Time{}, false, nil
		st.failing, st.failReason, st.wait, st.retryAt = false, "", 0, time.Time{}
		f.err = ErrNeedsLogin
		ev.Decision, ev.Reason = "deny", "needs-login "+code
		return ev, fmt.Sprintf("credenza: refresh: secret %s needs a new login: status %d %s", j.name, perm.Status, code)
	}

	// A transient failure of the exchange, or of the rotation write with
	// the result held so only the write is repeated.
	reason := "transient"
	if rotateFailed {
		reason = "rotate-write"
		st.held = got
	}
	st.lastError = reason
	if st.wait == 0 {
		st.wait = minWait
	} else {
		st.wait = min(2*st.wait, maxWait)
	}
	st.retryAt = now.Add(st.wait)
	f.tok, f.err = st.current(now)
	msg := fmt.Sprintf("credenza: refresh: secret %s: %s failure, retry in %v: %v", j.name, reason, st.wait, err)
	if st.failing && st.failReason == reason {
		return nil, msg
	}
	st.failing, st.failReason = true, reason
	ev.Decision, ev.Reason = "deny", reason
	return ev, msg
}
