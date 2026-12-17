// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package testing

import (
	"os"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// The recommended file must deny a Content-Type that declares a charset outside its list.
func TestRecommendedContentTypeCharset(t *testing.T) {
	rec, err := os.ReadFile("../coraza.conf-recommended")
	if err != nil {
		t.Fatal(err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(string(rec)).
		WithDirectives("SecRuleEngine On"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		contentType string // one Content-Type header per line
		wantRule    int    // 0 means the request must pass
	}{
		{"no charset", "application/x-www-form-urlencoded", 0},
		{"utf-8", "application/x-www-form-urlencoded; charset=utf-8", 0},
		{"upper case utf-8", "application/x-www-form-urlencoded; charset=UTF-8", 0},
		{"utf8 spelling", "application/json; charset=utf8", 0},
		{"us-ascii", "text/plain; charset=us-ascii", 0},
		{"iso-8859-1", "application/x-www-form-urlencoded; charset=ISO-8859-1", 0},
		{"windows-1252 quoted", "application/x-www-form-urlencoded; charset=\"windows-1252\"", 0},
		{"charset then parameter", "application/x-www-form-urlencoded; charset=utf-8; foo=bar", 0},
		{"ibm037", "application/x-www-form-urlencoded; charset=ibm037", 200010},
		{"ibm037 quoted", "application/x-www-form-urlencoded; charset=\"ibm037\"", 200010},
		{"cp1026", "application/x-www-form-urlencoded; charset=cp1026", 200010},
		{"utf-7", "application/json; charset=utf-7", 200010},
		{"rfc 2231 spelling", "application/x-www-form-urlencoded; charset*=utf-8''ibm037", 200010},
		{"prefix of an allowed name", "application/x-www-form-urlencoded; charset=utf-8x", 200010},
		{"charset declared twice", "application/x-www-form-urlencoded; charset=UTF-8; charset=ibm037", 200011},
		{"two Content-Type headers", "application/x-www-form-urlencoded\ntext/xml", 200013},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer func() {
				tx.ProcessLogging()
				tx.Close()
			}()
			tx.ProcessConnection("127.0.0.1", 12345, "127.0.0.1", 80)
			tx.ProcessURI("/search", "POST", "HTTP/1.1")
			tx.AddRequestHeader("Host", "www.example.com")
			for _, ct := range strings.Split(tc.contentType, "\n") {
				tx.AddRequestHeader("Content-Type", ct)
			}
			it := tx.ProcessRequestHeaders()
			if it == nil {
				body := "q=1"
				if strings.Contains(tc.contentType, "json") {
					body = "{}"
				}
				if _, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
					t.Fatal(err)
				}
				var perr error
				it, perr = tx.ProcessRequestBody()
				if perr != nil {
					t.Fatal(perr)
				}
			}
			if tc.wantRule == 0 {
				if it != nil {
					t.Fatalf("unexpected interruption by rule %d", it.RuleID)
				}
				return
			}
			if it == nil {
				t.Fatalf("expected rule %d to deny the request", tc.wantRule)
			}
			if it.RuleID != tc.wantRule || it.Status != 400 {
				t.Fatalf("got rule %d status %d, want rule %d status 400", it.RuleID, it.Status, tc.wantRule)
			}
		})
	}
}
