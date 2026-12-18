// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestProcessRequestServerAddr(t *testing.T) {
	tests := map[string]struct {
		addr net.Addr
		host string
		port string
	}{
		"no local address": {nil, "", "0"},
		"ipv4":             {&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8090}, "127.0.0.1", "8090"},
		"ipv6":             {&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}, "2001:db8::1", "443"},
		"unix socket":      {&net.UnixAddr{Name: "/tmp/coraza.sock", Net: "unix"}, "", "0"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.com/admin/", nil)
			if tc.addr != nil {
				req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, tc.addr))
			}
			waf, err := coraza.NewWAF(coraza.NewWAFConfig())
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction().(*corazawaf.Transaction)
			defer tx.Close()
			if _, err := processRequest(tx, req); err != nil {
				t.Fatal(err)
			}
			if got := tx.Variables().ServerAddr().Get(); got != tc.host {
				t.Errorf("SERVER_ADDR: want %q, got %q", tc.host, got)
			}
			if got := tx.Variables().ServerPort().Get(); got != tc.port {
				t.Errorf("SERVER_PORT: want %q, got %q", tc.port, got)
			}
		})
	}
}
