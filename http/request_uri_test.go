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
		target string
		want   string
	}{
		"client escapes":    {"/a%2Fb/x?c=%2F", "/a%2Fb/x?c=%2F"},
		"raw byte in path":  {"/a%2Fb/^?c=%2F", "/a%2Fb/^?c=%2F"},
		"escaped hash":      {"/a%2Fb/%23^", "/a%2Fb/%23^"},
		"plain path":        {"/plain/path?x=1", "/plain/path?x=1"},
		"escape after byte": {"/^/admin%2fusers", "/^/admin%2fusers"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig())
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction().(*corazawaf.Transaction)
			defer tx.Close()
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if _, err := processRequest(tx, req); err != nil {
				t.Fatal(err)
			}
			if got := tx.Variables().RequestURI().Get(); got != tc.want {
				t.Errorf("REQUEST_URI = %q, want %q", got, tc.want)
			}
		})
	}
}
