// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.no_regex_multiline

package operators

import "testing"

func TestRxByteMatcherMultiline(t *testing.T) {
	run(t, []struct {
		pattern, input string
		want           bool
	}{
		{`^world\xa0?`, "hello\nworld", true},
		{`hello\xa0?$`, "hello\nworld", true},
		{`^hello\xa0?$`, "hello", true},
		{`^world\xa0?`, "hello world", false},
	})
}
