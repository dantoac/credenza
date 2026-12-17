// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/policy"
)

// examplePlanAt7 is a plan at generation 7 that keeps pool/a, keeps the
// host pool-1 and creates pool-2.
func examplePlanAt7() SnapshotPlan {
	return SnapshotPlan{
		Precondition: Precondition{Generation: 7, WriterID: "AAAA-BBBB-CCCC-DDDD", WriterEpoch: 3},
		Scopes:       map[string]json.RawMessage{"pool/a": json.RawMessage(`{"grants":[]}`)},
		Hosts:        []HostSpec{{Name: "pool-1", From: []string{"192.0.2.0/24"}}, {Name: "pool-2", From: []string{}}},
		PlanHash:     examplePlan,
	}
}

// refusedAnswer fails unless err is a *BadAnswerError whose text and cause
// carry neither secret nor an escape sequence.
func refusedAnswer(t *testing.T, name, secret string, err error) {
	t.Helper()
	var bad *BadAnswerError
	if !errors.As(err, &bad) {
		t.Fatalf("%s: %v, want *BadAnswerError", name, err)
	}
	for _, text := range []string{err.Error(), bad.Err.Error()} {
		if strings.Contains(text, secret) || strings.Contains(text, "\x1b") {
			t.Fatalf("%s: error %q carries a secret or an escape", name, text)
		}
	}
}

func TestWireApplySnapshotRejectsBadAnswer(t *testing.T) {
	secret := newProxySecret(t)
	host := func(name any, s any) map[string]any { return map[string]any{"name": name, "proxy_secret": s} }
	good := func() map[string]any {
		return map[string]any{"generation": 8, "retained": []string{}, "created": []any{host("pool-2", secret)}}
	}
	for name, answer := range map[string]any{
		"null":                     nil,
		"empty object":             map[string]any{},
		"no generation":            map[string]any{"retained": []string{}, "created": []any{}},
		"no retained":              map[string]any{"generation": 8, "created": []any{}},
		"null retained":            map[string]any{"generation": 8, "retained": nil, "created": []any{}},
		"no created":               map[string]any{"generation": 8, "retained": []string{}},
		"older generation":         map[string]any{"generation": 6, "retained": []string{}, "created": []any{}},
		"created without secret":   map[string]any{"generation": 8, "retained": []string{}, "created": []any{map[string]any{"name": "pool-2"}}},
		"created without name":     map[string]any{"generation": 8, "retained": []string{}, "created": []any{map[string]any{"proxy_secret": secret}}},
		"created empty secret":     map[string]any{"generation": 8, "retained": []string{}, "created": []any{host("pool-2", "")}},
		"created short secret":     map[string]any{"generation": 8, "retained": []string{}, "created": []any{host("pool-2", secret[:42])}},
		"created other alphabet":   map[string]any{"generation": 8, "retained": []string{}, "created": []any{host("pool-2", "+"+secret[1:])}},
		"created not in the plan":  map[string]any{"generation": 8, "retained": []string{}, "created": []any{host("pool-3", secret)}},
		"created twice":            map[string]any{"generation": 8, "retained": []string{}, "created": []any{host("pool-2", secret), host("pool-2", secret)}},
		"created name with escape": map[string]any{"generation": 8, "retained": []string{}, "created": []any{host("pool-\x1b[2J", secret)}},
		"retained with escape":     map[string]any{"generation": 8, "retained": []string{"pool/\x1b[2J"}, "created": []any{}},
	} {
		c, _ := snapshotServer(t, nil, answer, nil)
		res, err := c.ApplySnapshot(context.Background(), examplePlanAt7())
		if res != nil {
			t.Fatalf("%s: ApplySnapshot returned %v", name, res)
		}
		refusedAnswer(t, name, secret, err)
	}
	// The same answer without a defect, and one of a plan that changed
	// nothing, are accepted.
	for name, answer := range map[string]map[string]any{
		"created":   good(),
		"unchanged": {"generation": 7, "retained": []string{}, "created": []any{}},
	} {
		c, _ := snapshotServer(t, nil, answer, nil)
		if _, err := c.ApplySnapshot(context.Background(), examplePlanAt7()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestWireRekeyHostRejectsBadAnswer(t *testing.T) {
	secret := newProxySecret(t)
	pre := examplePlanAt7().Precondition
	for name, answer := range map[string]any{
		"null":             nil,
		"empty object":     map[string]any{},
		"no secret":        map[string]any{"generation": 7},
		"empty secret":     map[string]any{"generation": 7, "proxy_secret": ""},
		"short secret":     map[string]any{"generation": 7, "proxy_secret": secret[:42]},
		"no generation":    map[string]any{"proxy_secret": secret},
		"other generation": map[string]any{"generation": 8, "proxy_secret": secret},
	} {
		c, _ := snapshotServer(t, nil, nil, answer)
		res, err := c.RekeyHost(context.Background(), "pool-1", pre)
		if res != nil {
			t.Fatalf("%s: RekeyHost returned %v", name, res)
		}
		refusedAnswer(t, name, secret, err)
	}
}

// TestWireWarningIsSanitized: a warning comes with a change in force, so
// it is cleaned, not refused: refusing it would lose the secrets.
func TestWireWarningIsSanitized(t *testing.T) {
	secret := newProxySecret(t)
	warning := "saved,\nbut \x1b[2Jthe backup failed " + strings.Repeat("x", maxMessage)
	c, _ := snapshotServer(t, nil,
		map[string]any{"generation": 8, "retained": []string{}, "created": []any{map[string]string{"name": "pool-2", "proxy_secret": secret}}, "warning": warning},
		map[string]any{"generation": 7, "proxy_secret": secret, "warning": warning})
	res, err := c.ApplySnapshot(context.Background(), examplePlanAt7())
	if err != nil || len(res.Created) != 1 || res.Created[0].ProxySecret != secret {
		t.Fatalf("ApplySnapshot: %v, %v", res, err)
	}
	rk, err := c.RekeyHost(context.Background(), "pool-1", examplePlanAt7().Precondition)
	if err != nil || rk.ProxySecret != secret {
		t.Fatalf("RekeyHost: %v, %v", rk, err)
	}
	for _, w := range []string{res.Warning, rk.Warning} {
		if !strings.HasPrefix(w, "saved, but [2Jthe backup failed") || len(w) > maxMessage || strings.ContainsAny(w, "\x1b\n") {
			t.Fatalf("warning %q, want it printable on one line and cut", w)
		}
	}
}

// TestWireAcceptsLongScopeNames: the server allows four parts of 64 bytes;
// a name it accepts must not lock its writer out.
func TestWireAcceptsLongScopeNames(t *testing.T) {
	part := strings.Repeat("a", 64)
	long := strings.Join([]string{part, part, part, part}, "/")
	if !policy.ValidScopeName(long) {
		t.Fatal("the server refuses the name; the test proves nothing")
	}
	get := exampleSnapshot()
	get["scopes"] = map[string]any{long: map[string]any{"grants": []any{}}}
	get["scope_hashes"] = map[string]string{long: examplePlan}
	c, _ := snapshotServer(t, get, map[string]any{"generation": 8, "retained": []string{long}, "created": []any{}}, nil)
	snap, err := c.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if _, ok := snap.Scopes[long]; !ok {
		t.Fatalf("scopes %v", mapKeys(snap.Scopes))
	}
	if res, err := c.ApplySnapshot(context.Background(), examplePlanAt7()); err != nil || !slices.Equal(res.Retained, []string{long}) {
		t.Fatalf("ApplySnapshot: %v, %v", res, err)
	}

	perms := []string{"mint", "scopes"}
	a := selfAnswer{Name: "backend", Perms: &perms, DefaultScope: long, Mint: []string{long}, ScopePrefix: long[:len(long)-1]}
	if self, err := a.check(); err != nil || self.DefaultScope != long || !slices.Equal(self.Mint, []string{long}) {
		t.Fatalf("Self: %+v, %v", self, err)
	}
	for name, edit := range map[string]func(a *selfAnswer){
		"default scope": func(a *selfAnswer) { a.DefaultScope = long + "/a" },
		"mint":          func(a *selfAnswer) { a.Mint = []string{"pool/ a"} },
	} {
		bad := a
		edit(&bad)
		if self, err := bad.check(); err == nil {
			t.Fatalf("%s that is not a scope name: Self accepted %+v", name, self)
		}
	}
}

// TestWireResultsHideSecretsFromSlog: a JSON handler encodes a value with
// encoding/json unless it has a LogValue.
func TestWireResultsHideSecretsFromSlog(t *testing.T) {
	secret := newProxySecret(t)
	host := CreatedHost{Name: "pool-2", ProxySecret: secret}
	res := SnapshotResult{Generation: 8, Retained: []string{}, Created: []CreatedHost{host}}
	rk := RekeyResult{ProxySecret: secret, Generation: 8}
	for name, v := range map[string]any{
		"CreatedHost": host, "*CreatedHost": &host, "SnapshotResult": res, "*SnapshotResult": &res, "RekeyResult": rk, "*RekeyResult": &rk,
	} {
		for _, format := range []string{"json", "text"} {
			var buf bytes.Buffer
			var h slog.Handler = slog.NewJSONHandler(&buf, nil)
			if format == "text" {
				h = slog.NewTextHandler(&buf, nil)
			}
			slog.New(h).Info("applied", "result", v)
			if strings.Contains(buf.String(), secret) {
				t.Fatalf("slog %s of a %s prints the proxy secret", format, name)
			}
			if strings.Contains(name, "Host") && !strings.Contains(buf.String(), "pool-2") {
				t.Fatalf("slog %s of a %s does not name the host: %s", format, name, buf.String())
			}
		}
	}
}

// TestWireConflictCode: the code of a 409 tells a writer whether to read
// again, publish under a new name or give up a host's name.
func TestWireConflictCode(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":"credenza: conflict: x","code":"generation"}`: CodeGeneration,
		`{"error":"credenza: conflict: x","code":"leased"}`:     CodeLeased,
		`{"error":"credenza: conflict: x","code":"foreign"}`:    CodeForeign,
		`{"error":"credenza: conflict: x"}`:                     "",
		`{"error":"credenza: conflict: x","code":"a\u001b[2J"}`: "a[2J",
	} {
		var apiErr *APIError
		if err := apiError(409, []byte(body)); !errors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != want || apiErr.Message != "conflict: x" {
			t.Errorf("%s: %+v, want code %q", body, apiErr, want)
		}
	}
}
