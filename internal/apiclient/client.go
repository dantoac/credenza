// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

// Package apiclient is the client of credenza's network API used by the
// credenza command. The transport, the signing, the server key pinning,
// the configuration file and the enrollment live in the public package
// client/wire; this package keeps the names the command already uses and
// delegates to it.
package apiclient

import (
	"context"

	"github.com/dantoac/credenza/v4/client/wire"
)

// The types and values of client/wire under their historical names.
type (
	Config           = wire.Config
	Client           = wire.Client
	APIError         = wire.APIError
	UnreachableError = wire.UnreachableError
	BadAnswerError   = wire.BadAnswerError
	WaitEndedError   = wire.WaitEndedError
	DirSyncError     = wire.DirSyncError
)

// DefaultUnlockHint is the unlock hint of a configuration that has none.
const DefaultUnlockHint = wire.DefaultUnlockHint

// ErrServerKeyChanged reports a server whose TLS key is not the pinned one.
var ErrServerKeyChanged = wire.ErrServerKeyChanged

// New returns a client for an enrolled configuration.
func New(cfg *Config) (*Client, error) { return wire.New(cfg) }

// Enroll creates a new client key and sends its public key to rawURL.
func Enroll(ctx context.Context, rawURL string) (cfg *Config, serverFP, clientFP string, err error) {
	return wire.Enroll(ctx, rawURL)
}

// DefaultConfigPath is $CREDENZA_CONFIG, or client.json under credenza in
// the user's configuration directory.
func DefaultConfigPath() (string, error) { return wire.DefaultConfigPath() }

// LoadConfig reads and validates the configuration at path.
func LoadConfig(path string) (*Config, error) { return wire.LoadConfig(path) }

// CheckDir returns an error unless dir is a directory with mode 0700.
func CheckDir(dir string) error { return wire.CheckDir(dir) }
