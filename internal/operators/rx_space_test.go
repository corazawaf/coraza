// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.no_regex_multiline

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRxSpaceClassIncludesVerticalTab(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		input   string
		want    bool
	}{
		{"space", `sleep\s*\(`, "sleep (5)", true},
		{"vertical tab", `sleep\s*\(`, "sleep\v(5)", true},
		{"tab newline formfeed cr", `a\s+b`, "a\t\n\f\rb", true},
		{"no blank", `a\sb`, "ab", false},
		{"inside set", `<embed[\s/+]`, "<embed\vsrc=x", true},
		{"negated set", `^[^\s]+$`, "a\vb", false},
		{"non-space", `^\S+$`, "a\vb", false},
		{"non-space plain", `^\S+$`, "ab", true},
		{"non-space in set", `^[\S]+$`, "a\vb", false},
		{"non-space in set plain", `^[\S]+$`, "abc", true},
		{"escaped backslash then s", `^a\\sb$`, "a\\sb", true},
		{"escaped backslash then s no vt", `^a\\sb$`, "a\vb", false},
		{"quoted text", `^a\Q\s\Eb$`, "a\vb", false},
		{"quoted text literal", `^a\Q\s\Eb$`, `a\sb`, true},
		{"posix class untouched", `^a[[:space:]]b$`, "a\vb", true},
		{"binary matcher", `\xac\s\xed`, "\xac\v\xed", true},
		{"other escapes untouched", `^\d\w$`, "1a", true},
		{"vertical space crlf", `a\v+b`, "a\r\nb", true},
		{"vertical space vt ff", `a\v+b`, "a\v\fb", true},
		{"vertical space unicode nel ls ps", `^a\v+b$`, "a\u0085\u2028\u2029b", true},
		{"vertical space excludes horizontal space", `^a\vb$`, "a b", false},
		{"vertical space in set", `^a[\v]+b$`, "a\r\nb", true},
		{"non-vertical space", `\A\V+\z`, "a b\tc", true},
		{"non-vertical space rejects lf", `\A\V+\z`, "a\nb", false},
		{"non-vertical space in set rejects cr", `\A[\V]+\z`, "a\rb", false},
		{"escaped backslash then v", `^a\\vb$`, `a\vb`, true},
		{"escaped backslash then v no cr", `^a\\vb$`, "a\rb", false},
		{"quoted v literal", `^a\Q\v\Eb$`, `a\vb`, true},
		{"quoted v no lf", `^a\Q\v\Eb$`, "a\nb", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			op, err := newRX(plugintypes.OperatorOptions{Arguments: tc.pattern})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			if got := op.Evaluate(tx, tc.input); got != tc.want {
				t.Errorf("%q on %q: got %v, want %v", tc.pattern, tc.input, got, tc.want)
			}
		})
	}
}
