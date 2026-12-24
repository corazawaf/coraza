// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestHeadersOnlyHandlerRunsResponsePhases(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(`
			SecRuleEngine On
			SecRule RESPONSE_HEADERS:X-Block "@streq true" "id:1,phase:3,deny,status:403"
		`))
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		blockValue string
		wantStatus int
		wantHeader string
	}{
		"matching header on implicit 200 is denied":  {"true", http.StatusForbidden, ""},
		"non-matching header on implicit 200 passes": {"false", http.StatusOK, "false"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Block", tc.blockValue)
			}))
			res := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodHead, "/report", nil)
			handler.ServeHTTP(res, req)

			if have := res.Code; have != tc.wantStatus {
				t.Errorf("want status %d, have %d", tc.wantStatus, have)
			}
			if have := res.Header().Get("X-Block"); have != tc.wantHeader {
				t.Errorf("want X-Block %q, have %q", tc.wantHeader, have)
			}
		})
	}
}
