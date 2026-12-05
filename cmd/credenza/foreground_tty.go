// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// terminalForeground reports whether this process is in the foreground
// process group of its controlling terminal: TIOCGPGRP on /dev/tty equals
// its own group. Without a controlling terminal it is false.
func terminalForeground() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	defer tty.Close()
	var pgrp int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, tty.Fd(), uintptr(syscall.TIOCGPGRP), uintptr(unsafe.Pointer(&pgrp))); errno != 0 {
		return false
	}
	return int(pgrp) == syscall.Getpgrp()
}
