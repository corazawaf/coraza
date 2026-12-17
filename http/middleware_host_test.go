// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// Not an engine profile: it tests how http.Request fields map to transaction variables.
func TestProcessRequestHostHeaderValues(t *testing.T) {
	tests := map[string]struct {
		host     string
		header   http.Header
		http2    bool
		expected []string
	}{
		"extra host field next to the authority": {
			host:     "www.coraza.io",
			header:   http.Header{"Host": {"evil.example"}},
			expected: []string{"evil.example", "www.coraza.io"},
		},
		"two host fields": {
			host:     "www.coraza.io",
			header:   http.Header{"Host": {"www.coraza.io", "wiki.example"}},
			expected: []string{"wiki.example", "www.coraza.io"},
		},
		"no host field": {
			host:     "www.coraza.io",
			header:   http.Header{},
			expected: []string{"www.coraza.io"},
		},
		"empty request host keeps the map entry": {
			host:     "",
			header:   http.Header{"Host": {"www.coraza.io"}},
			expected: []string{"www.coraza.io"},
		},
		"http2 without authority has no host header": {
			host:     "",
			header:   http.Header{},
			http2:    true,
			expected: nil,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest("GET", "https://www.coraza.io/test", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = tc.host
			req.Header = tc.header
			if tc.http2 {
				req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
			}
			waf, err := coraza.NewWAF(coraza.NewWAFConfig())
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction().(*corazawaf.Transaction)
			if _, err := processRequest(tx, req); err != nil {
				t.Fatal(err)
			}
			if got := tx.Variables().RequestHeaders().Get("host"); !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("REQUEST_HEADERS:host: got %q, want %q", got, tc.expected)
			}
		})
	}
}
