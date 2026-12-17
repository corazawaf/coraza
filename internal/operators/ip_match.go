// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.ipMatch

package operators

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Performs fast IPv4 or IPv6 address matching with support for CIDR notation.
// Can match individual IPs or IP ranges. Automatically adds appropriate subnet masks
// (/32 for IPv4, /128 for IPv6) when not specified.
//
// Arguments:
// Comma-separated list of IP addresses with optional CIDR blocks (e.g., "192.168.1.0/24, 10.0.0.1").
// An entry that is not an address or CIDR block makes the rule fail to load.
//
// Returns:
// true if the input IP address matches any of the provided IPs or ranges, false otherwise
//
// Example:
// ```seclang
// # Block specific IPs and ranges
// SecRule REMOTE_ADDR "@ipMatch 192.168.1.100,192.168.1.50,10.10.50.0/24" "id:160,deny,log"
//
// # Allow internal network
// SecRule REMOTE_ADDR "@ipMatch 10.0.0.0/8,172.16.0.0/12" "id:161,pass"
// ```
type ipMatch struct {
	// Sorted, non-overlapping address ranges, so a lookup is a binary search
	v4, v6 []ipRange
}

// ipRange holds the first and last address of a subnet, left-aligned in 16 bytes.
type ipRange struct{ lo, hi [16]byte }

var _ plugintypes.Operator = (*ipMatch)(nil)

func newIPMatch(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	var subnets []net.IPNet
	for sb := range strings.SplitSeq(data, ",") {
		sb = strings.TrimSpace(sb)
		if sb == "" {
			continue
		}
		if strings.Contains(sb, ":") && !strings.Contains(sb, "/") {
			// ipv6
			sb += "/128"
		} else if strings.Contains(sb, ".") && !strings.Contains(sb, "/") {
			// ipv4
			sb += "/32"
		}
		_, subnet, err := net.ParseCIDR(sb)
		if err != nil {
			return nil, fmt.Errorf("invalid IP address or CIDR block %q", sb)
		}
		subnets = append(subnets, *subnet)
	}
	m := &ipMatch{}
	var v4, v6 []ipRange
	for _, n := range subnets {
		ip, mask := n.IP, n.Mask
		if ip4 := ip.To4(); ip4 != nil {
			// An IPv4-mapped network is an IPv4 network, as net.IPNet.Contains reads it
			ip = ip4
			if len(mask) == net.IPv6len {
				mask = mask[12:]
			}
		}
		if len(ip) != len(mask) {
			continue
		}
		var r ipRange
		copy(r.lo[:], ip)
		copy(r.hi[:], ip)
		for i := range mask {
			r.hi[i] |= ^mask[i]
		}
		if len(ip) == net.IPv4len {
			v4 = append(v4, r)
		} else {
			v6 = append(v6, r)
		}
	}
	m.v4, m.v6 = mergeIPRanges(v4), mergeIPRanges(v6)
	return m, nil
}

func mergeIPRanges(rs []ipRange) []ipRange {
	sort.Slice(rs, func(i, j int) bool { return bytes.Compare(rs[i].lo[:], rs[j].lo[:]) < 0 })
	var out []ipRange
	for _, r := range rs {
		if n := len(out); n > 0 && bytes.Compare(r.lo[:], out[n-1].hi[:]) <= 0 {
			if bytes.Compare(r.hi[:], out[n-1].hi[:]) > 0 {
				out[n-1].hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func containsIP(rs []ipRange, ip [16]byte) bool {
	// First range that starts after ip; the one before it is the only candidate
	i := sort.Search(len(rs), func(i int) bool { return bytes.Compare(rs[i].lo[:], ip[:]) > 0 })
	return i > 0 && bytes.Compare(ip[:], rs[i-1].hi[:]) <= 0
}

func (o *ipMatch) Evaluate(tx plugintypes.TransactionState, value string) bool {
	ip := net.ParseIP(value)
	if ip == nil {
		return false
	}
	var key [16]byte
	if ip4 := ip.To4(); ip4 != nil {
		copy(key[:], ip4)
		return containsIP(o.v4, key)
	}
	copy(key[:], ip)
	return containsIP(o.v6, key)
}

func init() {
	Register("ipMatch", newIPMatch)
}
