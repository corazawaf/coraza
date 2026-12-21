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
		uriVar    string
		filename  string
		basename  string
		parseFlag string
	}{
		{"opaque absolute", http.MethodGet, "x:http://shop.example/.git/c%6fnfig?a=b", "http://shop.example/.git/config?a=b", "http://shop.example/.git/config", "config", "1"},
		{"opaque relative", http.MethodGet, "x:.git/config", ".git/config", ".git/config", "config", "1"},
		{"opaque with an invalid escape", http.MethodGet, "x:a%41%zz", "aA%zz", "aA%zz", "aA%zz", "1"},
		{"opaque lowercase connect is a normal method", "connect", "x:.git/config", ".git/config", ".git/config", "config", "1"},
		// Go's url.ParseRequestURI rejects this one: it is not parsed.
		{"connect authority form", http.MethodConnect, "127.0.0.1:443", "127.0.0.1:443", "", "", "0"},
		{"connect to an invalid authority", http.MethodConnect, "a b:443", "a b:443", "", "", "1"},
		// Go accepts http://, http://: and http://@, but they name no host.
		{"connect without a target", http.MethodConnect, "", "", "", "", "1"},
		{"connect to a port without a host", http.MethodConnect, ":", ":", "", "", "1"},
		{"connect to userinfo without a host", http.MethodConnect, "@", "@", "", "", "1"},
		{"connect with a query", http.MethodConnect, "shop.example:443?x=1", "/?x=1", "/", "/", "0"},
		// Go's net/http routes it as http://shop.example:443/admin?x=1.
		{"connect with a path", http.MethodConnect, "shop.example:443/admin?x=1", "/admin?x=1", "/admin", "admin", "0"},
		{"scheme only", http.MethodGet, "http:", "/", "/", "/", "0"},
		{"absolute form without path", http.MethodGet, "http://example.com?bar=baz", "/?bar=baz", "/", "/", "0"},
		{"scheme without host and path", http.MethodGet, "x:?bar=baz", "/?bar=baz", "/", "/", "0"},
		{"origin form", http.MethodGet, "/foo?bar=baz", "/foo?bar=baz", "/foo", "foo", "0"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tx := NewWAF().NewTransaction()
			defer tx.Close()
			tx.ProcessURI(test.uri, test.method, "HTTP/1.1")
			if got := tx.variables.requestURI.Get(); got != test.uriVar {
				t.Errorf("REQUEST_URI: want %q, got %q", test.uriVar, got)
			}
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
