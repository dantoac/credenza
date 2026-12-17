// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package wire

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/dantoac/credenza/v4/internal/sign"
)

// WaitApproved asks GET /v1/self every interval until the owner approves
// the key, then fills Name and UnlockHint of the client's configuration,
// and ProxySecret, ProxyPort and ProxyName when the approved permissions
// include proxy. It reads the permissions first: a client without proxy
// is approved with no proxy secret, and any proxy member the server sent
// it anyway is dropped; a client with proxy is refused without one. It
// keeps asking through the pending and the busy answer and through
// network failures (a dropped connection, a timeout, a credenza
// restarting), and returns at once any other error answer, a changed
// server key, a 2xx answer that does not decode and an approval that is
// not valid (permissions absent or unknown included). A non-nil failing
// is called once, at the first network failure, with a short cause that
// holds no secret. When ctx ends first it returns a *WaitEndedError,
// which matches ctx's error and carries the network failure of the last
// attempt if that one failed.
func (c *Client) WaitApproved(ctx context.Context, every time.Duration, failing func(cause string)) error {
	if every <= 0 {
		return errors.New("WaitApproved needs a positive interval")
	}
	t := time.NewTimer(every)
	defer t.Stop()
	var last error
	noted := false
	for {
		var ans selfAnswer
		err := c.Do(ctx, "GET", "/v1/self", nil, &ans)
		var apiErr *APIError
		var bad *BadAnswerError
		switch {
		case err == nil:
			self, err := ans.check()
			if err != nil {
				return fmt.Errorf("approved, but %w", err)
			}
			if self.Has(PermProxy) {
				if ans.ProxySecret == "" {
					return errors.New("approved, but the server sent no proxy secret")
				}
				if self.ProxyPort < 1 || self.ProxyPort > 65535 {
					return fmt.Errorf("approved, but the server sent the proxy port %d, outside 1-65535", self.ProxyPort)
				}
				c.cfg.ProxyPort, c.cfg.ProxySecret, c.cfg.ProxyName = self.ProxyPort, ans.ProxySecret, self.ProxyName
			} else {
				c.cfg.ProxyPort, c.cfg.ProxySecret, c.cfg.ProxyName = 0, "", ""
			}
			c.cfg.Name = self.Name
			c.cfg.UnlockHint = self.UnlockHint
			return nil
		case errors.As(err, &apiErr):
			// A busy server (503) asks for a retry, like the pending
			// answer; every refusal is another error answer.
			if !apiErr.Pending && apiErr.Status != http.StatusServiceUnavailable {
				return err
			}
			last = nil
		case errors.Is(err, ErrServerKeyChanged):
			return err
		case errors.As(err, &bad):
			return err
		case ctx.Err() != nil:
			return waitEnded(ctx, last)
		default:
			if failing != nil && !noted {
				noted = true
				failing(shortCause(err))
			}
			last = err
		}
		t.Reset(every)
		select {
		case <-ctx.Done():
			return waitEnded(ctx, last)
		case <-t.C:
		}
	}
}

// WaitEndedError is WaitApproved's error when its context ends first.
// Err is the context's error; Last is the network failure of the last
// attempt, or nil when that attempt got an answer.
type WaitEndedError struct {
	Err, Last error
}

func (e *WaitEndedError) Error() string {
	if e.Last == nil {
		return e.Err.Error()
	}
	return e.Err.Error() + "; last attempt: " + e.Last.Error()
}

func (e *WaitEndedError) Unwrap() []error {
	if e.Last == nil {
		return []error{e.Err}
	}
	return []error{e.Err, e.Last}
}

// waitEnded is WaitApproved's error when ctx ends.
func waitEnded(ctx context.Context, last error) error {
	return &WaitEndedError{Err: ctx.Err(), Last: last}
}

// shortCause is a network failure of WaitApproved in a few words: "no
// answer" for a credenza that refuses connections, else the error without
// the URL the caller already names.
func shortCause(err error) string {
	if errors.As(err, new(*UnreachableError)) {
		return "no answer"
	}
	if inner := errors.Unwrap(err); inner != nil {
		err = inner
	}
	return printable(err.Error(), 120)
}

// Enroll creates a new client key and sends its public key to the
// credenza at rawURL. This first contact accepts the Ed25519 key the
// server presents and pins it in cfg.ServerKey; the owner compares
// serverFP with what credenza client approve shows. The returned cfg has
// no name yet: WaitApproved fills it.
func Enroll(ctx context.Context, rawURL string) (cfg *Config, serverFP, clientFP string, err error) {
	base, err := parseURL(rawURL)
	if err != nil {
		return nil, "", "", err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", "", err
	}
	// Any Ed25519 key is accepted here; the one pinned is read from the
	// connection that answered.
	hc := httpClient(func(cs tls.ConnectionState) error {
		_, err := leafKey(cs.PeerCertificates)
		return err
	})
	defer hc.CloseIdleConnections()
	body, err := json.Marshal(map[string]string{"key": base64.StdEncoding.EncodeToString(pub)})
	if err != nil {
		return nil, "", "", err
	}
	req, err := newRequest(ctx, "POST", base+"/v1/enroll", body)
	if err != nil {
		return nil, "", "", err
	}
	var res struct {
		Server string `json:"server"`
	}
	cs, err := send(hc, req, base, DefaultUnlockHint, &res)
	if err != nil {
		return nil, "", "", err
	}
	if cs == nil {
		return nil, "", "", errors.New("the server presented no key")
	}
	serverKey, err := leafKey(cs.PeerCertificates)
	if err != nil {
		return nil, "", "", err
	}
	serverFP = sign.Fingerprint(serverKey)
	if res.Server != serverFP {
		return nil, "", "", fmt.Errorf("the server's TLS key %s is not the key %q it names", serverFP, printable(res.Server, 80))
	}
	cfg = &Config{
		URL:       base,
		ServerKey: base64.StdEncoding.EncodeToString(serverKey),
		Key:       base64.StdEncoding.EncodeToString(key.Seed()),
	}
	return cfg, serverFP, sign.Fingerprint(pub), nil
}
