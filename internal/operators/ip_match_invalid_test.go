// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/io"
)

func TestIPMatchRejectsUnparsableEntry(t *testing.T) {
	for _, arg := range []string{
		"203.0.113.0/255.255.255.0",
		"198.51.100.9 203.0.113.0/24",
		"10.0.0.0/33",
		"::1/129",
		"10.0.0.1-10.0.0.9",
		"10.0.0.*",
		"example.com",
		"192.0.2.1,not-an-ip",
	} {
		t.Run(arg, func(t *testing.T) {
			if _, err := newIPMatch(plugintypes.OperatorOptions{Arguments: arg}); err == nil {
				t.Errorf("%q was accepted", arg)
			}
		})
	}
}

func TestIPMatchAcceptsValidList(t *testing.T) {
	op, err := newIPMatch(plugintypes.OperatorOptions{Arguments: "192.0.2.1, 10.0.0.0/8,,2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"192.0.2.1": true, "10.9.9.9": true, "2001:db8::5": true, "192.0.2.2": false} {
		if got := op.Evaluate(nil, ip); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestIPMatchFromFileTrailingComment(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "l.dat"), []byte("# head\n203.0.113.7 # botnet\n198.51.100.0/24   # net, ticket 4711\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	op, err := newIPMatchFromFile(plugintypes.OperatorOptions{Arguments: filepath.Join(dir, "l.dat"), Path: []string{"."}, Root: io.OSFS{}})
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"203.0.113.7": true, "198.51.100.200": true, "203.0.113.8": false} {
		if got := op.Evaluate(nil, ip); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestIPMatchFromFileRejectsBadLine(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "l.dat"), []byte("203.0.113.0/255.255.255.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newIPMatchFromFile(plugintypes.OperatorOptions{Arguments: filepath.Join(dir, "l.dat"), Path: []string{"."}, Root: io.OSFS{}}); err == nil {
		t.Error("bad line accepted")
	}
}
