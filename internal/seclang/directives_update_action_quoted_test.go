// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestSecRuleUpdateActionByIDQuotedListWithSpaces(t *testing.T) {
	tests := []struct {
		name       string
		directive  string
		wantStatus int
		wantErr    bool
	}{
		{"no space", `SecRuleUpdateActionById 1001 "deny,status:403"`, 403, false},
		{"space after comma", `SecRuleUpdateActionById 1001 "deny, status:403"`, 403, false},
		{"space after comma with a range of one", `SecRuleUpdateActionById 1001-1001 "deny, status:403"`, 403, false},
		{"space after comma, id range", `SecRuleUpdateActionById 1001-1002 "deny, status:403"`, 403, false},
		{"several ids and a range", `SecRuleUpdateActionById 1001 1002 1003-1004 "deny, status:403"`, 403, false},
		{"unquoted single action", `SecRuleUpdateActionById 1001 deny`, 200, false},
		{"blank inside a quoted value", `SecRuleUpdateActionById 1001 "deny,status:403,msg:'A new message'"`, 403, false},
		{"no id before the list", `SecRuleUpdateActionById "deny, status:403"`, 0, true},
		{"unclosed quoted list", `SecRuleUpdateActionById 1001 "deny,status:403`, 0, true},
		{"text after the quoted list", `SecRuleUpdateActionById 1001 "msg:'x'" SecRule ARGS "@rx a" "id:1003,phase:1,deny"`, 0, true},
		{"line continuation joins the next rule", "SecRuleUpdateActionById 1001 \"msg:'x'\" \\\nSecRule ARGS \"@rx a\" \"id:1003,phase:1,deny\"", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			p := NewParser(waf)
			err := p.FromString(`
SecRuleEngine On
SecRule REQUEST_URI "@rx ^/test" "id:1001,phase:1,pass,nolog,status:200"
SecRule REQUEST_URI "@rx ^/other" "id:1002,phase:1,pass,nolog,status:200"
` + tt.directive)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			tx := waf.NewTransaction()
			tx.ProcessURI("/test", "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			it := tx.Interruption()
			if it == nil || it.Action != "deny" || it.Status != tt.wantStatus {
				t.Errorf("want deny with status %d, have %+v", tt.wantStatus, it)
			}
		})
	}
}
