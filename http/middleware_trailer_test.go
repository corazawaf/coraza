// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// net/http fills req.Trailer while the body is read, so a profile cannot state what the handler gets.
func TestProcessRequestTrailers(t *testing.T) {
	tests := map[string]string{
		"body read to its end":        "",
		"body over the partial limit": "SecRequestBodyLimit 4\nSecRequestBodyLimitAction ProcessPartial",
	}
	for name, directives := range tests {
		t.Run(name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRequestBodyAccess().WithDirectives(directives))
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()

			req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
				"POST /test HTTP/1.1\r\nHost: www.coraza.io\r\nTransfer-Encoding: chunked\r\nTrailer: X-Announced\r\n\r\n" +
					"8\r\ntest=456\r\n0\r\nX-Announced: a\r\nX-Not-Announced: b\r\n\r\n")))
			if err != nil {
				t.Fatal(err)
			}

			if it, err := processRequest(tx, req); err != nil {
				t.Fatal(err)
			} else if it != nil {
				t.Fatalf("unexpected interruption: %v", it)
			}

			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			if want, have := "test=456", string(body); want != have {
				t.Errorf("unexpected request body, want: %q, have: %q", want, have)
			}
			if len(req.Trailer) != 0 {
				t.Errorf("trailer fields no rule inspected reach the handler: %v", req.Trailer)
			}
		})
	}
}
