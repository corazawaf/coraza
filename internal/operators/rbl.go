// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.rbl

package operators

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

const timeout = 500 * time.Millisecond

// Description:
// Looks up the input IP address in the specified RBL (Real-time Block List) service.
// Performs DNS lookups to check if the IP is listed. Sets TX.httpbl_msg variable with
// the response text if found. Has a 500ms timeout for DNS queries.
//
// Arguments:
// RBL hostname to query (e.g., "sbl-xbl.spamhaus.org").
//
// Returns:
// true if the IP address is found in the RBL, false otherwise or on timeout
//
// Example:
// ```seclang
// # Check IP against Spamhaus blocklist
// SecRule REMOTE_ADDR "@rbl sbl-xbl.spamhaus.org" "id:183,deny,log,msg:'IP found in RBL'"
//
// # Multiple RBL checks
// SecRule REMOTE_ADDR "@rbl dnsbl.example.com" "id:184,deny"
// ```
type rbl struct {
	service  string
	resolver *net.Resolver
}

var _ plugintypes.Operator = (*rbl)(nil)

func newRBL(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	return &rbl{
		service:  data,
		resolver: net.DefaultResolver,
	}, nil
}

// https://github.com/mrichman/godnsbl
// https://github.com/SpiderLabs/ModSecurity/blob/b66224853b4e9d30e0a44d16b29d5ed3842a6b11/src/operators/rbl.cc
func (o *rbl) Evaluate(tx plugintypes.TransactionState, ipAddr string) bool {
	// Buffered so a late goroutine can send and exit; it never touches tx.
	resC := make(chan rblAnswer, 1)
	ctx, cancel := context.WithCancel(context.Background())

	defer func() {
		cancel()
	}()

	addr := fmt.Sprintf("%s.%s", reverseIPv4(ipAddr), o.service)
	// A name DNS cannot carry is not looked up: no goroutine is started and
	// the system resolver never sees it.
	if !isQueryableName(addr) {
		return false
	}
	// "fe80::1%eth0" + service parses as an IP literal that LookupHost returns without a query.
	if _, err := netip.ParseAddr(addr); err == nil {
		return false
	}
	go func(ctx context.Context) {
		res, err := o.resolver.LookupHost(ctx, addr)
		if err != nil {
			resC <- rblAnswer{}
			return
		}
		ans := rblAnswer{listed: true}
		if len(res) > 0 {
			// The address record is the listing; the TXT record only carries the reason.
			txt, err := o.resolver.LookupTXT(ctx, addr)
			if err == nil && len(txt) > 0 {
				ans.status, ans.hasStatus = txt[0], true
			}
		}
		resC <- ans
	}(ctx)

	select {
	case ans := <-resC:
		if ans.hasStatus {
			tx.Variables().TX().Set("httpbl_msg", []string{ans.status})
			tx.CaptureField(0, ans.status)
		}
		return ans.listed
	case <-time.After(timeout):
		return false
	}
}

// rblAnswer is what the lookup goroutine hands back to Evaluate.
type rblAnswer struct {
	listed    bool
	status    string
	hasStatus bool
}

// reverseIPv4 returns "d.c.b.a" for "a.b.c.d", the form blocklists publish.
// Anything that is not a plain IPv4 address is returned unchanged.
func reverseIPv4(s string) string {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() {
		return s
	}
	b := ip.As4()
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}

// isQueryableName reports whether name fits in a DNS query: at most 253
// bytes without the trailing dot, and every label 1 to 63 bytes (RFC 1035,
// section 2.3.4).
func isQueryableName(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}

func init() {
	Register("rbl", newRBL)
}
