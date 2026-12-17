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
			// The WAF starts with text/plain and text/html pre-seeded by default; each
			// case's SecResponseBodyMimeType directive appends the same two again.
			if got := strings.Join(waf.ResponseBodyMimeTypes, " "); got != "text/plain text/html" {
				t.Errorf("mime types: got %q", got)
			}
			if got := waf.Rules.Count(); got != tc.wantRules {
				t.Errorf("rules: got %d, want %d", got, tc.wantRules)
			}
		})
	}
}

func TestHashLinesInContinuedDirectives(t *testing.T) {
	tCases := map[string]struct {
		input string
		want  string
	}{
		"hash lines inside operator quotes are kept": {
			"SecRule ARGS \"@pm <#assign \\\n    #foreach \\\n    #parse \\\n    freemarker\" \\\n    \"id:1001,phase:2,deny\"",
			"\"@pm <#assign #foreach #parse freemarker\"",
		},
		"hash line inside operator quotes at end of input": {
			"SecRule ARGS \"@pm <#assign \\\n    #foreach\" \"id:1001,phase:2,deny\"",
			"\"@pm <#assign #foreach\"",
		},
		"comment between continued arguments is skipped": {
			"SecRule ARGS \"@pm a\" \\\n    # note\n    \"id:1001,phase:2,deny\"",
			"\"@pm a\"",
		},
		"comment inside action quotes is skipped": {
			"SecRule ARGS \"@pm a\" \"id:1001,\\\n# tag:x,\\\nphase:2,deny\"",
			"\"id:1001,phase:2,deny\"",
		},
	}
	for name, tc := range tCases {
		t.Run(name, func(t *testing.T) {
			waf := coraza.NewWAF()
			if err := NewParser(waf).FromString(tc.input); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			r := waf.Rules.FindByID(1001)
			if r == nil {
				t.Fatal("rule 1001 not loaded")
			}
			if !strings.Contains(r.Raw(), tc.want) {
				t.Errorf("rule text %q does not contain %q", r.Raw(), tc.want)
			}
		})
	}
}
