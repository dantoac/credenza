// Copyright (C) 2026 Daniel Aguayo
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"net/netip"
)

// HostSpec is one proxy-only client a client with the hosts permission
// wants: its name and the networks it may connect from (empty: any). See
// ApplySnapshot.
type HostSpec struct {
	Name string
	From []netip.Prefix
}

// checkFrom refuses an invalid network and returns the networks masked.
func checkFrom(from []netip.Prefix) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(from))
	for _, f := range from {
		if !f.IsValid() {
			return nil, usage("invalid network %v", f)
		}
		out = append(out, f.Masked())
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
