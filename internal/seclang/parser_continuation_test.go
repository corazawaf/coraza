// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"strings"
	"testing"

	coraza "github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestLineContinuationEnd(t *testing.T) {
	const action = `SecAction "id:1,phase:1,pass"`
	tests := map[string]struct {
		input     string
		wantRules int
	}{
		"empty line":      {"SecResponseBodyMimeType text/plain \\\n text/html \\\n\n" + action, 1},
		"blank line":      {"SecResponseBodyMimeType text/plain \\\n text/html \\\n   \n" + action, 1},
		"crlf empty line": {"SecResponseBodyMimeType text/plain \\\r\n text/html \\\r\n\r\n" + action, 1},
		"list at the end": {action + "\nSecResponseBodyMimeType text/plain \\\n text/html \\", 1},
		"action at the end": {
			"SecRuleEngine On\nSecResponseBodyMimeType text/plain text/html\nSecAction \"id:1,phase:1,pass\" \\", 1,
		},
		"empty line in backticks": {"SecResponseBodyMimeType text/plain text/html\n" + action + "\nSecDataset test `\na\n\nb\n`", 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			waf := coraza.NewWAF()
			if err := NewParser(waf).FromString(tc.input); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := strings.Join(waf.ResponseBodyMimeTypes, " "); got != "text/plain text/html" {
				t.Errorf("mime types: got %q", got)
			}
			if got := waf.Rules.Count(); got != tc.wantRules {
				t.Errorf("rules: got %d, want %d", got, tc.wantRules)
			}
		})
	}
}
