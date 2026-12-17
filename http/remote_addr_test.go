// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"net/http"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestProcessRequestRemoteAddrShapes(t *testing.T) {
	tests := []struct {
		remoteAddr string
		wantAddr   string
		wantPort   string
	}{
		{"192.0.2.1:8080", "192.0.2.1", "8080"},
		{"[2001:db8::1]:8080", "2001:db8::1", "8080"},
		{"192.0.2.1", "192.0.2.1", "0"},
		{"2001:db8::1", "2001:db8::1", "0"},
		{"[2001:db8::1]", "2001:db8::1", "0"},
		{"", "", "0"},
	}
	for _, tc := range tests {
		t.Run(tc.remoteAddr, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://www.coraza.io/test", nil)
			req.RemoteAddr = tc.remoteAddr
			waf, _ := coraza.NewWAF(coraza.NewWAFConfig())
			tx := waf.NewTransaction().(*corazawaf.Transaction)
			defer tx.Close()
			if _, err := processRequest(tx, req); err != nil {
				t.Fatal(err)
			}
			if got := tx.Variables().RemoteAddr().Get(); got != tc.wantAddr {
				t.Errorf("REMOTE_ADDR: want %q, got %q", tc.wantAddr, got)
			}
			if got := tx.Variables().RemotePort().Get(); got != tc.wantPort {
				t.Errorf("REMOTE_PORT: want %q, got %q", tc.wantPort, got)
			}
		})
	}
}
