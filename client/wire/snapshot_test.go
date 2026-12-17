// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/sign"
)

const examplePlan = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// snapshotServer answers GET and PUT /v1/snapshot and the rekey of a host
// with the given bodies, after checking the signature, and keeps the last
// request body by path.
func snapshotServer(t *testing.T, get, put, rekey any) (*Client, map[string][]byte) {
	t.Helper()
	identity := newKey(t)
	v := &verifier{serverFP: sign.Fingerprint(pubOf(identity)), nonces: sign.NewNonceCache(16)}
	seen := map[string][]byte{}
	srv := newFakeServer(t, identity, func(w http.ResponseWriter, r *http.Request, body []byte) {
		if err := v.check(r, body); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "credenza: " + err.Error()})
			return
		}
		seen[r.Method+" "+r.URL.Path] = body
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/snapshot":
			writeJSON(w, http.StatusOK, get)
		case "PUT /v1/snapshot":
			writeJSON(w, http.StatusOK, put)
		case "POST /v1/hosts/pool-1/rekey":
			writeJSON(w, http.StatusOK, rekey)
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "credenza: not found"})
		}
	})
	cfg, key := testConfig(t, srv.url, pubOf(identity))
	v.client = pubOf(key)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c, seen
}

func exampleSnapshot() map[string]any {
	return map[string]any{
		"generation": 7, "writer_id": "AAAA-BBBB-CCCC-DDDD", "writer_epoch": 3,
		"scopes":        map[string]any{"pool/a": map[string]any{"grants": []any{}}},
		"scope_hashes":  map[string]string{"pool/a": examplePlan},
		"hosts":         []any{map[string]any{"name": "pool-1", "from": []string{"192.0.2.0/24"}, "created_by": "backend"}},
		"foreign_hosts": []any{map[string]any{"name": "pool-9", "created_by": "owner"}},
	}
}

// newProxySecret returns a proxy secret of the form the server makes.
func newProxySecret(t *testing.T) string {
	t.Helper()
	s, err := client.NewProxySecret()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWireSnapshotRoundTrip(t *testing.T) {
	secret := newProxySecret(t)
	c, seen := snapshotServer(t, exampleSnapshot(), map[string]any{
		"generation": 8, "retained": []string{"pool/old"},
		"created": []any{map[string]string{"name": "pool-2", "proxy_secret": secret}},
	}, nil)
	ctx := context.Background()
	snap, err := c.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := Precondition{Generation: 7, WriterID: "AAAA-BBBB-CCCC-DDDD", WriterEpoch: 3}
	if snap.Precondition != want || len(snap.Scopes) != 1 || snap.ScopeHashes["pool/a"] != examplePlan {
		t.Fatalf("snapshot %+v", snap)
	}
	if len(snap.Hosts) != 1 || snap.Hosts[0].Name != "pool-1" || !slices.Equal(snap.Hosts[0].From, []string{"192.0.2.0/24"}) || snap.Hosts[0].CreatedBy != "backend" {
		t.Fatalf("hosts %+v", snap.Hosts)
	}
	if len(snap.ForeignHosts) != 1 || snap.ForeignHosts[0].Name != "pool-9" || snap.ForeignHosts[0].CreatedBy != "owner" {
		t.Fatalf("foreign hosts %+v", snap.ForeignHosts)
	}

	res, err := c.ApplySnapshot(ctx, SnapshotPlan{
		Precondition: snap.Precondition,
		Scopes:       snap.Scopes,
		Hosts:        []HostSpec{{Name: "pool-1", From: []string{"192.0.2.0/24"}}, {Name: "pool-2", From: []string{}}},
		PlanHash:     examplePlan,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Generation != 8 || !slices.Equal(res.Retained, []string{"pool/old"}) || len(res.Created) != 1 || res.Created[0].ProxySecret != secret {
		t.Fatalf("result %+v", res)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(seen["PUT /v1/snapshot"], &body); err != nil {
		t.Fatal(err)
	}
	got := mapKeys(body)
	slices.Sort(got)
	if !slices.Equal(got, []string{"generation", "hosts", "plan_hash", "scopes", "writer_epoch", "writer_id"}) {
		t.Fatalf("PUT members %v", got)
	}
	if string(body["generation"]) != "7" || string(body["writer_epoch"]) != "3" || string(body["plan_hash"]) != `"`+examplePlan+`"` {
		t.Fatalf("PUT body %s", seen["PUT /v1/snapshot"])
	}
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestWireSnapshotResultHidesSecrets(t *testing.T) {
	res := SnapshotResult{Generation: 8, Created: []CreatedHost{{Name: "pool-2", ProxySecret: proxySecret}}, Warning: "w"}
	for _, s := range []string{fmt.Sprint(res), fmt.Sprintf("%v", res), fmt.Sprintf("%+v", res), fmt.Sprintf("%#v", res),
		fmt.Sprint(res.Created[0]), fmt.Sprintf("%#v", res.Created[0]), fmt.Sprintf("%v", &res)} {
		if strings.Contains(s, proxySecret) {
			t.Fatalf("formatted result %q carries the proxy secret", s)
		}
		if !strings.Contains(s, "pool-2") {
			t.Fatalf("formatted result %q does not name the host", s)
		}
	}
	rk := RekeyResult{ProxySecret: proxySecret, Generation: 8}
	for _, s := range []string{fmt.Sprint(rk), fmt.Sprintf("%#v", rk), fmt.Sprintf("%+v", &rk)} {
		if strings.Contains(s, proxySecret) {
			t.Fatalf("formatted rekey %q carries the proxy secret", s)
		}
	}
}

func TestWireApplySnapshotRefusesIncompletePlan(t *testing.T) {
	c, seen := snapshotServer(t, nil, map[string]any{"generation": 1}, nil)
	ctx := context.Background()
	full := SnapshotPlan{Scopes: map[string]json.RawMessage{}, Hosts: []HostSpec{}, PlanHash: examplePlan}
	for name, edit := range map[string]func(p *SnapshotPlan){
		"nil scopes":       func(p *SnapshotPlan) { p.Scopes = nil },
		"nil hosts":        func(p *SnapshotPlan) { p.Hosts = nil },
		"host nil from":    func(p *SnapshotPlan) { p.Hosts = []HostSpec{{Name: "pool-1"}} },
		"short plan hash":  func(p *SnapshotPlan) { p.PlanHash = "abc" },
		"upper plan hash":  func(p *SnapshotPlan) { p.PlanHash = strings.ToUpper(examplePlan) },
		"empty plan hash":  func(p *SnapshotPlan) { p.PlanHash = "" },
		"long plan hash":   func(p *SnapshotPlan) { p.PlanHash = examplePlan + "0" },
		"non hex plan has": func(p *SnapshotPlan) { p.PlanHash = strings.Repeat("g", 64) },
	} {
		p := full
		edit(&p)
		if _, err := c.ApplySnapshot(ctx, p); err == nil {
			t.Fatalf("%s: ApplySnapshot accepted the plan", name)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("an incomplete plan reached the server: %v", mapKeys(seen))
	}
}

func TestWireSnapshotRejectsBadAnswer(t *testing.T) {
	for name, edit := range map[string]func(m map[string]any){
		"host with a bad network": func(m map[string]any) {
			m["hosts"] = []any{map[string]any{"name": "pool-1", "from": []string{"not-a-net"}}}
		},
		"host with a bad name": func(m map[string]any) {
			m["hosts"] = []any{map[string]any{"name": "Pool 1\x1b[0m", "from": []string{}}}
		},
		"host without from":   func(m map[string]any) { m["hosts"] = []any{map[string]any{"name": "pool-1", "created_by": "backend"}} },
		"host with from null": func(m map[string]any) { m["hosts"] = []any{map[string]any{"name": "pool-1", "from": nil}} },
		"no scope hashes":     func(m map[string]any) { delete(m, "scope_hashes") },
		"scope without hash": func(m map[string]any) {
			m["scopes"].(map[string]any)["pool/b"] = map[string]any{"grants": []any{}}
		},
		"hash of no scope": func(m map[string]any) {
			m["scope_hashes"] = map[string]string{"pool/a": examplePlan, "pool/b": examplePlan}
		},
		"scope name of five parts": func(m map[string]any) {
			m["scopes"], m["scope_hashes"] = map[string]any{"a/b/c/d/e": map[string]any{}}, map[string]string{"a/b/c/d/e": examplePlan}
		},
		"foreign host bad name": func(m map[string]any) { m["foreign_hosts"] = []any{map[string]any{"name": "\x1b]0;x\x07"}} },
		"missing generation":    func(m map[string]any) { delete(m, "generation") },
		"missing writer epoch":  func(m map[string]any) { delete(m, "writer_epoch") },
		"missing scopes":        func(m map[string]any) { delete(m, "scopes") },
		"bad scope hash":        func(m map[string]any) { m["scope_hashes"] = map[string]string{"pool/a": "x"} },
		"proxy secret in a host": func(m map[string]any) {
			m["hosts"] = []any{map[string]any{"name": "pool-1", "from": []string{}, "proxy_secret": proxySecret}}
		},
		"writer id not printable": func(m map[string]any) { m["writer_id"] = "AAAA\x1b[2J" },
		"scope name not printable": func(m map[string]any) {
			m["scopes"], m["scope_hashes"] = map[string]any{"pool/\x1b[2J": map[string]any{}}, map[string]string{"pool/\x1b[2J": examplePlan}
		},
	} {
		get := exampleSnapshot()
		edit(get)
		c, _ := snapshotServer(t, get, nil, nil)
		_, err := c.Snapshot(context.Background())
		var bad *BadAnswerError
		if !errors.As(err, &bad) {
			t.Fatalf("%s: Snapshot = %v, want *BadAnswerError", name, err)
		}
		if strings.Contains(err.Error(), proxySecret) || strings.Contains(err.Error(), "\x1b") {
			t.Fatalf("%s: error %q carries a secret or an escape", name, err)
		}
	}
}

func TestWireRekeyHostSendsPrecondition(t *testing.T) {
	secret := newProxySecret(t)
	c, seen := snapshotServer(t, nil, nil, map[string]any{"proxy_secret": secret, "generation": 7})
	pre := Precondition{Generation: 7, WriterID: "AAAA-BBBB-CCCC-DDDD", WriterEpoch: 3}
	res, err := c.RekeyHost(context.Background(), "pool-1", pre)
	if err != nil {
		t.Fatal(err)
	}
	if res.ProxySecret != secret || res.Generation != 7 || res.Warning != "" {
		t.Fatalf("rekey %+v", res)
	}
	var got Precondition
	if err := json.Unmarshal(seen["POST /v1/hosts/pool-1/rekey"], &got); err != nil || got != pre {
		t.Fatalf("rekey body %s (%v), want %+v", seen["POST /v1/hosts/pool-1/rekey"], err, pre)
	}
}
