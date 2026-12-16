// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"bufio"
	"net/http"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestProcessRequestFilenameMatchesURLPath(t *testing.T) {
	tests := map[string]struct {
		line     string
		filename string
	}{
		"origin form":                  {"GET /a/b?x=1 HTTP/1.1", "/a/b"},
		"origin form double slash":     {"GET //a/b HTTP/1.1", "//a/b"},
		"absolute form":                {"GET http://example.com/a/b HTTP/1.1", "/a/b"},
		"absolute form without host":   {"GET http:/a/b HTTP/1.1", "/a/b"},
		"escaped slash after scheme":   {"GET http:/%2F.git/config HTTP/1.1", "//.git/config"},
		"escaped slash and raw caret":  {"GET http:/%2F.git/config/^/.. HTTP/1.1", "//.git/config/^/.."},
		"escaped slash and raw brace":  {"GET https:/%2Fadmin/{ HTTP/1.1", "//admin/{"},
		"escaped slash, encoded caret": {"GET http:/%2F.git/config/%5E/.. HTTP/1.1", "//.git/config/^/.."},
		"empty authority, raw caret":   {"GET http:////a/^ HTTP/1.1", "//a/^"},
		"options star":                 {"OPTIONS * HTTP/1.1", "*"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			req, err := readRequestLine(tc.line)
			if err != nil {
				t.Fatal(err)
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
			got := tx.Variables().RequestFilename().Get()
			if got != tc.filename {
				t.Errorf("REQUEST_FILENAME: want %q, got %q", tc.filename, got)
			}
			if got != req.URL.Path {
				t.Errorf("REQUEST_FILENAME %q differs from the handler path %q", got, req.URL.Path)
			}
		})
	}
}

func readRequestLine(line string) (*http.Request, error) {
	return http.ReadRequest(bufio.NewReader(strings.NewReader(line + "\r\nHost: shop.example\r\n\r\n")))
}
