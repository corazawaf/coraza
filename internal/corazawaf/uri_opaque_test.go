// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"net/http"
	"testing"
)

func TestProcessURIOpaqueAndEmptyPath(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		uri       string
		filename  string
		basename  string
		parseFlag string
	}{
		{"opaque absolute", http.MethodGet, "x:http://shop.example/.git/c%6fnfig?a=b", "http://shop.example/.git/config", "config", "1"},
		{"opaque relative", http.MethodGet, "x:.git/config", ".git/config", "config", "1"},
		{"opaque lowercase connect is a normal method", "connect", "x:.git/config", ".git/config", "config", "1"},
		{"connect authority form", http.MethodConnect, "shop.example:443", "", "", "0"},
		{"absolute form without path", http.MethodGet, "http://example.com?bar=baz", "/", "/", "0"},
		{"scheme without host and path", http.MethodGet, "x:?bar=baz", "/", "/", "0"},
		{"origin form", http.MethodGet, "/foo?bar=baz", "/foo", "foo", "0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tx := NewWAF().NewTransaction()
			defer tx.Close()
			tx.ProcessURI(test.uri, test.method, "HTTP/1.1")
			if got := tx.variables.requestFilename.Get(); got != test.filename {
				t.Errorf("REQUEST_FILENAME: want %q, got %q", test.filename, got)
			}
			if got := tx.variables.requestBasename.Get(); got != test.basename {
				t.Errorf("REQUEST_BASENAME: want %q, got %q", test.basename, got)
			}
			if got := tx.variables.uriParseError.Get(); got != test.parseFlag {
				t.Errorf("URI_PARSE_ERROR: want %q, got %q", test.parseFlag, got)
			}
		})
	}
}
