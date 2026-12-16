// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRegexSelectorMatchesKeysWithNewline(t *testing.T) {
	tests := []struct {
		name     string
		rule     string
		argName  string
		wantDeny bool
	}{
		{"selector matches a key with a space", `SecRule ARGS_GET:/^a.+b$/ "@rx x" "id:1,phase:1,deny"`, "a b", true},
		{"selector matches a key with a line feed", `SecRule ARGS_GET:/^a.+b$/ "@rx x" "id:1,phase:1,deny"`, "a\nb", true},
		{"selector matches a key with a carriage return", `SecRule ARGS_GET:/^a.+b$/ "@rx x" "id:1,phase:1,deny"`, "a\rb", true},
		{"exclusion also covers a key with a line feed", `SecRule ARGS_GET|!ARGS_GET:/^a.+b$/ "@rx x" "id:1,phase:1,deny"`, "a\nb", false},
		{"exclusion leaves other keys", `SecRule ARGS_GET|!ARGS_GET:/^a.+b$/ "@rx x" "id:1,phase:1,deny"`, "other", true},
		{"selector that does not match", `SecRule ARGS_GET:/^a.+b$/ "@rx x" "id:1,phase:1,deny"`, "zzz", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := NewParser(waf).FromString("SecRuleEngine On\n" + tt.rule); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			tx.AddGetRequestArgument(tt.argName, "x")
			tx.ProcessURI("/", "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			if have := tx.Interruption() != nil; have != tt.wantDeny {
				t.Errorf("denied = %v, want %v", have, tt.wantDeny)
			}
		})
	}
}
