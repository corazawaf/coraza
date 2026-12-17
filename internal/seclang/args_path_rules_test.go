// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestArgsRuleSeesPathArguments(t *testing.T) {
	tests := []struct {
		name     string
		rule     string
		wantDeny bool
	}{
		{"ARGS sees the path argument value", `SecRule ARGS "@contains evil" "id:1,phase:1,deny"`, true},
		{"ARGS with a key selector sees the path argument", `SecRule ARGS:id "@contains evil" "id:1,phase:1,deny"`, true},
		{"ARGS with a regex selector sees the path argument", `SecRule ARGS:/^i/ "@contains evil" "id:1,phase:1,deny"`, true},
		{"ARGS_PATH sees the path argument", `SecRule ARGS_PATH "@contains evil" "id:1,phase:1,deny"`, true},
		{"exclusion removes the path argument", `SecRule ARGS|!ARGS:id "@contains evil" "id:1,phase:1,deny"`, false},
		{"unrelated key does not match", `SecRule ARGS:other "@contains evil" "id:1,phase:1,deny"`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := NewParser(waf).FromString("SecRuleEngine On\n" + tt.rule); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			tx.AddPathRequestArgument("id", "evil")
			tx.ProcessURI("/users/evil/profile", "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			if have := tx.Interruption() != nil; have != tt.wantDeny {
				t.Errorf("denied = %v, want %v", have, tt.wantDeny)
			}
		})
	}
}
