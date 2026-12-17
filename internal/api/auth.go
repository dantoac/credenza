// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/dantoac/credenza/v4/internal/client"
	"github.com/dantoac/credenza/v4/internal/service"
	"github.com/dantoac/credenza/v4/internal/sign"
	"github.com/dantoac/credenza/v4/internal/store"
)

// testHookMarked, when set by a test, runs right after a connection is
// marked as a client's and before its record is read.
var testHookMarked func()

// errTooLarge is a request body over maxBody.
var errTooLarge = errors.New("request body too large")

// signedHandler serves a request signed by the approved client p, whose
// stored record was c when the request was checked. body is the exact
// request body the signature covers.
type signedHandler func(w http.ResponseWriter, r *http.Request, p service.Principal, c client.Client, body []byte)

// signed checks the signature of a network request before h runs. The
// body is read first, up to maxBody, and those same bytes are what the
// signature is checked against and what h gets. A key still pending is
// 403 {"pending":true}; an approved client must connect from its From
// networks and may have at most MaxPerClient requests in progress. A
// valid request from an approved client frees the connection's
// unauthenticated slot and marks the connection as that client's.
func (s *Server) signed(h signedHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := readBody(w, r)
		if err != nil {
			s.fail(w, err)
			return
		}
		// The key is looked up once, before Verify, to pick the nonce
		// cache. A pending key, which anyone can get by enrolling, never
		// touches the shared cache: its nonces go to pendingNonces only.
		// An approved key's request is also refused when its nonce is in
		// pendingNonces, so a request signed while the key was pending
		// cannot be replayed once the owner approves it.
		pub, name, known := s.svc.KeyFor(r.Header.Get(sign.HeaderKey))
		nonces := s.nonces
		if name == "" {
			nonces = s.pendingNonces
		}
		now := s.now()
		fp, err := sign.Verify(r, body, func(string) (ed25519.PublicKey, bool) {
			return pub, known
		}, s.fp, now, nonces)
		if err == nil && name != "" && s.pendingNonces.Seen(fp, r.Header.Get(sign.HeaderNonce), now) {
			err = sign.ErrReplay
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		if name == "" {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"pending": true, "error": "credenza: enrollment pending the owner's approval",
			})
			return
		}
		// The connection is marked before the record is read: a removal
		// that runs from here on finds it through CloseClient, and one
		// that ran before is seen by the re-check below, which closes it.
		tc, tracked := r.Context().Value(connKey{}).(*trackedConn)
		if tracked && !s.conns.mark(tc, name) {
			w.Header().Set("Connection", "close")
			writeError(w, http.StatusTooManyRequests, "too many connections from this client")
			return
		}
		if testHookMarked != nil {
			testHookMarked()
		}
		c, ok := s.svc.State.View().Clients[name]
		if stored, err := c.PublicKey(); !ok || err != nil || sign.Fingerprint(stored) != fp {
			// The client was removed or rekeyed after the key lookup.
			w.Header().Set("Connection", "close")
			s.fail(w, sign.ErrUnknownKey)
			return
		}
		addr, ok := remoteIP(r.RemoteAddr)
		if !ok || !c.AllowsAddr(addr) {
			w.Header().Set("Connection", "close")
			s.fail(w, fmt.Errorf("%w: client %q may not connect from %s", service.ErrForbidden, name, addr))
			return
		}
		if tracked {
			s.conns.authenticate(tc)
		}
		if !s.slots.acquire(name) {
			writeError(w, http.StatusTooManyRequests, "too many simultaneous requests from this client, retry")
			return
		}
		defer s.slots.release(name)
		h(w, r, service.Principal{Name: name}, c, body)
	})
}

// readBody reads the whole request body, at most maxBody bytes.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, errTooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("%w: reading the request body: %v", service.ErrUsage, err)
	}
	return body, nil
}

// decode parses body into v strictly: unknown members and trailing data
// are ErrUsage. An empty body leaves v unchanged.
func decode(body []byte, v any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	return decodeRequired(body, v)
}

// decodeRequired is decode for a body that must be present: an empty one
// is ErrUsage.
func decodeRequired(body []byte, v any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return fmt.Errorf("%w: request body required", service.ErrUsage)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: request body: %v", service.ErrUsage, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: request body: trailing data", service.ErrUsage)
	}
	return nil
}

// statusOf maps an error of the service or of sign to its HTTP status.
func statusOf(err error) int {
	var skew *sign.SkewError
	switch {
	case errors.Is(err, sign.ErrBusy), errors.Is(err, store.ErrLocked):
		return http.StatusServiceUnavailable
	case errors.As(err, &skew), errors.Is(err, sign.ErrReplay), errors.Is(err, sign.ErrBadSignature),
		errors.Is(err, sign.ErrUnknownKey), errors.Is(err, sign.ErrMalformed):
		return http.StatusUnauthorized
	case errors.Is(err, errTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, service.ErrUsage):
		return http.StatusBadRequest
	case errors.Is(err, service.ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, service.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, service.ErrConflict):
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

// fail answers a network request with the status and message of err. An
// unexpected error is logged and answered without detail; a full nonce
// cache is "server busy, retry"; an unknown key and a bad signature share
// one text, so a caller cannot probe which fingerprints are registered.
func (s *Server) fail(w http.ResponseWriter, err error) {
	code := statusOf(err)
	if errors.Is(err, sign.ErrUnknownKey) || errors.Is(err, sign.ErrBadSignature) {
		writeError(w, code, "invalid signature")
		return
	}
	switch code {
	case http.StatusServiceUnavailable:
		writeError(w, code, "server busy, retry")
	case http.StatusInternalServerError:
		s.logf("%v", err)
		writeError(w, code, "internal error")
	default:
		writeError(w, code, err.Error())
	}
}

// adminFail answers an admin request with the status and message of err;
// the owner sees the detail of unexpected errors too. A store held by
// another credenza process (store.Lock does not wait) is a fixed retry
// message.
func adminFail(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrLocked) {
		writeError(w, http.StatusServiceUnavailable, store.ErrLocked.Error()+"; retry")
		return
	}
	writeError(w, statusOf(err), err.Error())
}

func (s *Server) logf(format string, args ...any) {
	if s.cfg.ErrorLog != nil {
		s.cfg.ErrorLog.Printf("credenza: "+format, args...)
	}
}

// writeError answers {"error":"credenza: <msg>"} with msg on one line.
func writeError(w http.ResponseWriter, code int, msg string) {
	msg = strings.Join(strings.Fields(strings.TrimPrefix(msg, "credenza: ")), " ")
	writeJSON(w, code, map[string]string{"error": "credenza: " + msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
