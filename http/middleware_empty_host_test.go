// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package http

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// TestEmptyHostHeaderIsSeenByRules sends raw requests, because net/http clients
// cannot produce an empty Host header, and checks which ones a rule on Host catches.
func TestEmptyHostHeaderIsSeenByRules(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRule REQUEST_HEADERS:Host "!@streq shop.example" "id:1000,phase:1,t:none,deny,status:403"
SecRule REQUEST_HEADERS:Host "@rx ^$" "id:1001,phase:1,t:none,deny,status:403"
SecRule REQUEST_PROTOCOL "!@streq HTTP/1.1" "id:1002,phase:1,t:none,deny,status:403"
`))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	})))
	defer srv.Close()

	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"named host allowed", "GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n", "200"},
		{"other host denied", "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", "403"},
		{"http10 without host denied", "GET / HTTP/1.0\r\n\r\n", "403"},
		{"empty host header denied", "GET / HTTP/1.1\r\nHost:\r\n\r\n", "403"},
		{"empty host header http10 denied", "GET / HTTP/1.0\r\nHost:\r\n\r\n", "403"},
		{"named host http10 denied by protocol", "GET / HTTP/1.0\r\nHost: shop.example\r\n\r\n", "403"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.Write([]byte(tc.raw)); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(line, " "+tc.want+" ") {
				t.Fatalf("status line %q, want %s", line, tc.want)
			}
		})
	}
}
