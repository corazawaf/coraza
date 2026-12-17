// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"strings"
	"testing"
)

// A transaction switched from DetectionOnly to On by ctl:ruleEngine must use
// the body limit action the operator wrote, not the one forced for DetectionOnly.
func TestCtlRuleEngineOnRestoresBodyLimitActions(t *testing.T) {
	waf, err := NewWAF(NewWAFConfig().WithDirectives(`
		SecRuleEngine DetectionOnly
		SecRequestBodyAccess On
		SecRequestBodyLimit 16
		SecRequestBodyLimitAction Reject
		SecResponseBodyAccess On
		SecResponseBodyLimit 16
		SecResponseBodyLimitAction Reject
		SecResponseBodyMimeType text/plain
		SecRule REQUEST_URI "@beginsWith /admin" "id:1,phase:1,pass,nolog,ctl:ruleEngine=On"
	`))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("a", 64)
	tests := []struct {
		name string
		uri  string
		want int
	}{
		{"switched to On", "/admin", 413},
		{"stays DetectionOnly", "/other", 0},
	}
	for _, tt := range tests {
		t.Run("request "+tt.name, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessURI(tt.uri, "POST", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			it, _, err := tx.WriteRequestBody([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == 0 && it != nil {
				t.Fatalf("unexpected interruption %+v", it)
			}
			if tt.want != 0 && (it == nil || it.Status != tt.want) {
				t.Fatalf("want interruption with status %d, have %+v", tt.want, it)
			}
		})
		t.Run("response "+tt.name, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessURI(tt.uri, "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			tx.AddResponseHeader("Content-Type", "text/plain")
			tx.ProcessResponseHeaders(200, "HTTP/1.1")
			it, _, err := tx.WriteResponseBody([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == 0 && it != nil {
				t.Fatalf("unexpected interruption %+v", it)
			}
			if tt.want != 0 && it == nil {
				t.Fatalf("want an interruption, have none")
			}
		})
	}
}
