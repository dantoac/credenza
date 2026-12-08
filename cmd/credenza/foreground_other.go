// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package main

// terminalForeground is false where run does not check the terminal: run
// then forwards every signal it catches.
func terminalForeground() bool { return false }
