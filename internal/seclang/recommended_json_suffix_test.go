// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/environment"
)

// The rule under test is the one shipped in coraza.conf-recommended.
func TestRecommendedFileSelectsJSONForSuffixTypes(t *testing.T) {
	if !environment.HasAccessToFS {
		t.Skip("no filesystem access")
	}
	waf := corazawaf.NewWAF()
	err := NewParser(waf).FromString(`
		Include ../../coraza.conf-recommended
		SecRuleEngine On
		SecRule ARGS "@contains <script>" "id:1001,phase:2,deny,status:403"
	`)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{
		"application/vnd.acme.note+json":                true,
		"application/vnd.acme_note+json":                true,
		"application/vnd.acme+note+json":                true,
		"application/vnd.acme~note+json; charset=utf-8": true,
		"application/+json":                             true,
		"application/octet-stream; a=x+json":            false,
		"application/x-www-form-urlencoded, x+json":     false,
	}
	for contentType, denied := range tests {
		t.Run(contentType, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessURI("/notes", "POST", "HTTP/1.1")
			tx.AddRequestHeader("Content-Type", contentType)
			tx.ProcessRequestHeaders()
			if _, _, err := tx.WriteRequestBody([]byte(`{"comment": "<script>alert(1)</script>"}`)); err != nil {
				t.Fatal(err)
			}
			it, err := tx.ProcessRequestBody()
			if err != nil {
				t.Fatal(err)
			}
			if got := it != nil && it.RuleID == 1001; got != denied {
				t.Errorf("interruption = %+v, want denied by 1001 = %t", it, denied)
			}
		})
	}
}
