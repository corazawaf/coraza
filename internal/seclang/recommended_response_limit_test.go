// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !no_fs_access

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// TestRecommendedConfRejectsTruncatedJSONResponse checks that the shipped
// configuration rejects a parsed JSON response that lost values to SecArgumentsLimit.
func TestRecommendedConfRejectsTruncatedJSONResponse(t *testing.T) {
	tests := map[string]struct {
		responseBody string
		wantRuleID   int
	}{
		"response within the limit": {`{"a":1,"b":2}`, 0},
		"response over the limit":   {`{"a":1,"b":2,"c":3}`, 200012},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			err := NewParser(waf).FromString(`
				Include ../../coraza.conf-recommended
				SecRuleEngine On
				SecArgumentsLimit 2
				SecResponseBodyMimeType application/json
				SecRule RESPONSE_HEADERS:Content-Type "@beginsWith application/json" "id:1,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON"
			`)
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessRequestHeaders()
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			tx.AddResponseHeader("Content-Type", "application/json")
			tx.ProcessResponseHeaders(200, "HTTP/1.1")
			if _, _, err := tx.WriteResponseBody([]byte(tc.responseBody)); err != nil {
				t.Fatal(err)
			}
			it, err := tx.ProcessResponseBody()
			if err != nil {
				t.Fatal(err)
			}
			got := 0
			if it != nil {
				got = it.RuleID
			}
			if got != tc.wantRuleID {
				t.Errorf("interrupted by rule %d, want %d", got, tc.wantRuleID)
			}
		})
	}
}
