// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package refresh renews the access token of a renewable secret with an
// OAuth refresh token (RFC 6749, section 6), as its profile says.
package refresh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dantoac/credenza/v4/internal/policy"
)

// DefaultLifetime is how long an access token lives when no source of the
// profile gives an expiry.
const DefaultLifetime = 10 * time.Minute

const (
	maxResponse = 64 << 10
	// maxExpiry keeps every expiry far from time overflow: 9999-12-31.
	maxExpiry = 253402300799
	// maxExpiresIn is the largest expires_in, in seconds, that is
	// accepted; a bigger value does not give a lifetime.
	maxExpiresIn = 100 * 365 * 24 * 3600
)

// knownCodes are the error codes of the endpoint that are kept, as fixed
// local labels; any other code is dropped, so no response text (a code
// may echo a token) reaches an error, the audit or the log.
var knownCodes = map[string]string{
	"invalid_grant":             "invalid_grant",
	"invalid_client":            "invalid_client",
	"unauthorized_client":       "unauthorized_client",
	"invalid_scope":             "invalid_scope",
	"unsupported_grant_type":    "unsupported_grant_type",
	"refresh_token_reused":      "refresh_token_reused",
	"refresh_token_expired":     "refresh_token_expired",
	"refresh_token_invalidated": "refresh_token_invalidated",
}

// localCode returns the fixed local label of the endpoint code c, or
// "permanent" when c is empty or not a known code.
func localCode(c string) string {
	if l, ok := knownCodes[c]; ok {
		return l
	}
	return "permanent"
}

// Result is a successful renewal.
type Result struct {
	AccessToken string
	// RefreshToken is the new refresh token, or empty when the response
	// has none or repeats the one that was sent.
	RefreshToken string
	Expires      time.Time
	// Source is where Expires comes from: "expires_in", "jwt-exp",
	// "fixed" or "default".
	Source string
}

// PermanentError is a refusal of the endpoint that retrying will not fix:
// status 400 or 401, such as invalid_grant. The secret needs a new login.
type PermanentError struct {
	Status int
	// Code is the endpoint's error code as a fixed local label, only if
	// it is one of knownCodes; otherwise empty.
	Code string
}

func (e *PermanentError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("refresh refused: status %d", e.Status)
	}
	return fmt.Sprintf("refresh refused: status %d %s", e.Status, e.Code)
}

// NewHTTPClient returns the client credenza renews with: 30 seconds in
// total, no proxy, TLS 1.2 or later with the system roots, and no
// redirects followed.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConns:          2,
			IdleConnTimeout:       30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Exchange trades refreshToken for a new access token at p.TokenURL. A
// *PermanentError means the endpoint refused the refresh token; any other
// error is transient. No error carries refreshToken or response text.
func Exchange(ctx context.Context, hc *http.Client, p policy.Profile, refreshToken string, now time.Time) (Result, error) {
	if hc == nil {
		return Result{}, errors.New("refresh: no HTTP client")
	}
	if u, err := url.Parse(p.TokenURL); err != nil || u.Scheme != "https" {
		return Result{}, errors.New("refresh: token URL must use https")
	}
	body, ctype, err := requestBody(p, refreshToken)
	if err != nil {
		return Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, bytes.NewReader(body))
	if err != nil {
		return Result{}, errors.New("refresh: bad token URL")
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Accept", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return Result{}, transportError(err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return Result{}, errors.New("refresh: reading response failed")
	}
	if len(raw) > maxResponse {
		return Result{}, fmt.Errorf("refresh: response over %d bytes", maxResponse)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return parseSuccess(p, raw, refreshToken, now)
	case http.StatusBadRequest, http.StatusUnauthorized:
		return Result{}, &PermanentError{Status: resp.StatusCode, Code: errorCodeOf(raw)}
	}
	return Result{}, fmt.Errorf("refresh: unexpected status %d", resp.StatusCode)
}

// transportError maps an error of the HTTP client to a fixed text. The
// client's own text is never kept: for a malformed response it quotes what
// the endpoint sent. Only sentinels that carry no remote text are wrapped.
func transportError(err error) error {
	var (
		netErr  net.Error
		dnsErr  *net.DNSError
		opErr   *net.OpError
		verify  *tls.CertificateVerificationError
		unknown x509.UnknownAuthorityError
		host    x509.HostnameError
		invalid x509.CertificateInvalidError
	)
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("refresh: request canceled: %w", context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("refresh: request timed out: %w", context.DeadlineExceeded)
	case errors.As(err, &netErr) && netErr.Timeout():
		return errors.New("refresh: request timed out")
	case errors.As(err, &dnsErr):
		return errors.New("refresh: name resolution failed")
	case errors.As(err, &verify), errors.As(err, &unknown), errors.As(err, &host), errors.As(err, &invalid):
		return errors.New("refresh: certificate rejected")
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return errors.New("refresh: connection failed")
	}
	return errors.New("refresh: request failed")
}

func requestBody(p policy.Profile, refreshToken string) ([]byte, string, error) {
	pairs := make(map[string]string, len(p.Extra)+3)
	for k, v := range p.Extra {
		pairs[k] = v
	}
	pairs["grant_type"] = "refresh_token"
	pairs["client_id"] = p.ClientID
	pairs["refresh_token"] = refreshToken

	if p.Encoding == "form" {
		v := make(url.Values, len(pairs))
		for k, s := range pairs {
			v.Set(k, s)
		}
		return []byte(v.Encode()), "application/x-www-form-urlencoded", nil
	}
	b, err := json.Marshal(pairs, json.Deterministic(true))
	if err != nil {
		return nil, "", errors.New("refresh: cannot encode request")
	}
	return b, "application/json", nil
}

// errorCodeOf returns the error code of a refusal, or "".
func errorCodeOf(raw []byte) string {
	var r struct {
		Error any `json:"error"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return ""
	}
	var code string
	switch e := r.Error.(type) {
	case string:
		code = e
	case map[string]any:
		code, _ = e["code"].(string)
	}
	return knownCodes[code]
}

func parseSuccess(p policy.Profile, raw []byte, sent string, now time.Time) (Result, error) {
	var r struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    any    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Result{}, errors.New("refresh: response is not a token response")
	}
	if r.AccessToken == "" {
		return Result{}, errors.New("refresh: response has no access_token")
	}
	if !cleanToken(r.AccessToken) {
		return Result{}, errors.New("refresh: access_token is not usable as a header value")
	}
	res := Result{AccessToken: r.AccessToken}
	if r.RefreshToken != "" && r.RefreshToken != sent {
		// The refresh token travels in an encoded body, never in a
		// header, so only its encoding matters.
		if !utf8.ValidString(r.RefreshToken) {
			return Result{}, errors.New("refresh: refresh_token is not usable")
		}
		res.RefreshToken = r.RefreshToken
	}
	res.Expires, res.Source = expiry(p, r.ExpiresIn, r.AccessToken, now)
	return res, nil
}

// cleanToken reports whether s has no control bytes and no space at either
// end, so it is safe as a header value.
func cleanToken(s string) bool {
	if s == "" || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// expiry walks the profile's lifetime sources in order; the first that
// gives a value wins.
func expiry(p policy.Profile, expiresIn any, access string, now time.Time) (time.Time, string) {
	for _, src := range p.Lifetime {
		switch src {
		case "expires_in":
			if d, ok := expiresInDuration(expiresIn); ok {
				return now.Add(d), "expires_in"
			}
		case "jwt-exp":
			if t, ok := jwtExp(access, now.Add(p.Margin())); ok {
				return t, "jwt-exp"
			}
		default:
			if d, err := time.ParseDuration(src); err == nil && d > 0 {
				return now.Add(d), "fixed"
			}
		}
	}
	return now.Add(DefaultLifetime), "default"
}

// expiresInDuration reads expires_in, a number of seconds that servers
// send as a JSON number or, less often, as a string.
func expiresInDuration(v any) (time.Duration, bool) {
	var sec float64
	switch n := v.(type) {
	case float64:
		sec = n
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		sec = f
	default:
		return 0, false
	}
	if !(sec > 0) || sec > maxExpiresIn {
		return 0, false
	}
	return time.Duration(sec * float64(time.Second)), true
}

// jwtExp reads exp from the body of a three-part JWT. The signature is not
// checked: the value only schedules the next renewal. An exp that is not
// after floor gives no value: the issuer's clock may be ahead of ours, and
// an already-due expiry would renew on every request.
func jwtExp(tok string, floor time.Time) (time.Time, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, false
	}
	var c struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(b, &c) != nil {
		return time.Time{}, false
	}
	if !(c.Exp > 0) || c.Exp > maxExpiry {
		return time.Time{}, false
	}
	sec, frac := math.Modf(c.Exp)
	t := time.Unix(int64(sec), int64(frac*1e9))
	if !t.After(floor) {
		return time.Time{}, false
	}
	return t, true
}
