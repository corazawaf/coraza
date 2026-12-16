// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"fmt"
	"math/rand"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// linearIPMatch is the plain scan the operator used before: the reference for the answers.
func linearIPMatch(list, value string) bool {
	ip := net.ParseIP(value)
	for _, sb := range strings.Split(list, ",") {
		sb = strings.TrimSpace(sb)
		if sb == "" {
			continue
		}
		if strings.Contains(sb, ":") && !strings.Contains(sb, "/") {
			sb += "/128"
		} else if strings.Contains(sb, ".") && !strings.Contains(sb, "/") {
			sb += "/32"
		}
		_, n, err := net.ParseCIDR(sb)
		if err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func TestIPMatchSameAnswersAsLinearScan(t *testing.T) {
	lists := []string{
		"", " , ,1.2.3.4", "0.0.0.0/0", "::/0", "::/0,1.2.3.4", "1.2.3.4", "1.2.3.0/24,1.2.3.4,1.2.0.0/16",
		"10.0.0.0/8,10.1.0.0/16,10.1.1.1", "2001:db8::/32,2001:db8:1::1", "::ffff:1.2.3.4", "::ffff:0:0/96,1.2.3.4",
		"1.2.3.4/32,1.2.3.5/32,1.2.3.6/31", "255.255.255.255,0.0.0.0", "::1,::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	values := []string{
		"", "x", "1.2.3", "1.2.3.4", "1.2.3.5", "1.2.3.7", "1.2.9.9", "10.1.1.1", "10.2.0.0", "0.0.0.0", "255.255.255.255",
		"::", "::1", "::ffff:1.2.3.4", "::ffff:9.9.9.9", "2001:db8::1", "2001:db8:1::1", "2001:db9::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		" 1.2.3.4", "1.2.3.4 ", "01.2.3.4", "1.2.3.4/32",
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 300; i++ {
		var parts []string
		for j := r.Intn(6); j >= 0; j-- {
			if r.Intn(3) == 0 {
				parts = append(parts, fmt.Sprintf("2001:db8:%x::%x/%d", r.Intn(4), r.Intn(4), 32+r.Intn(97)))
			} else {
				parts = append(parts, fmt.Sprintf("%d.%d.%d.%d/%d", r.Intn(3), r.Intn(3), r.Intn(3), r.Intn(3), r.Intn(33)))
			}
		}
		lists = append(lists, strings.Join(parts, ","))
	}
	for i := 0; i < 200; i++ {
		values = append(values, fmt.Sprintf("%d.%d.%d.%d", r.Intn(3), r.Intn(3), r.Intn(3), r.Intn(3)),
			fmt.Sprintf("2001:db8:%x::%x", r.Intn(4), r.Intn(4)))
	}
	for _, l := range lists {
		op, err := newIPMatch(plugintypes.OperatorOptions{Arguments: l})
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range values {
			if got, want := op.Evaluate(nil, v), linearIPMatch(l, v); got != want {
				t.Errorf("list %q value %q: got %v, want %v", l, v, got, want)
			}
		}
	}
}

func TestIPMatchLookupDoesNotGrowWithList(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&sb, "10.%d.%d.%d,", i>>16&255, i>>8&255, i&255)
	}
	op, err := newIPMatch(plugintypes.OperatorOptions{Arguments: sb.String()})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 40000; i++ {
		if op.Evaluate(nil, "1.1.1.1") {
			t.Fatal("unexpected match")
		}
	}
	if !op.Evaluate(nil, "10.0.78.31") {
		t.Fatal("expected match")
	}
	// A full scan took about 10 s here; a lookup takes a few milliseconds
	if d := time.Since(start); d > time.Second {
		t.Errorf("40000 lookups in a 20000-entry list took %v", d)
	}
}
