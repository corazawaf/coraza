// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestProcessRequestKeepsTargetAsReceived(t *testing.T) {
	tests := map[string]struct {
		method string
		target string
		want   string
	}{
		"client escapes":    {http.MethodGet, "/a%2Fb/x?c=%2F", "/a%2Fb/x?c=%2F"},
		"raw byte in path":  {http.MethodGet, "/a%2Fb/^?c=%2F", "/a%2Fb/^?c=%2F"},
		"escaped hash":      {http.MethodGet, "/a%2Fb/%23^", "/a%2Fb/%23^"},
		"plain path":        {http.MethodGet, "/plain/path?x=1", "/plain/path?x=1"},
		"escape after byte": {http.MethodGet, "/^/admin%2fusers", "/^/admin%2fusers"},
		"connect authority": {http.MethodConnect, "shop.example:443", "shop.example:443"},
		"connect with path": {http.MethodConnect, "shop.example:443/admin?x=1", "shop.example:443/admin?x=1"},
		"connect with //":   {http.MethodConnect, "//x/y", "//x/y"},
		"connect userinfo":  {http.MethodConnect, "x@/admin", "x@/admin"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig())
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction().(*corazawaf.Transaction)
			defer tx.Close()
			req := httptest.NewRequest(tc.method, tc.target, nil)
			if _, err := processRequest(tx, req); err != nil {
				t.Fatal(err)
			}
			if got := tx.Variables().RequestURIRaw().Get(); got != tc.want {
				t.Errorf("REQUEST_URI_RAW = %q, want %q", got, tc.want)
			}
		})
	}
}
