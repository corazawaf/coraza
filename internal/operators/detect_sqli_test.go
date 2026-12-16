// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

var sqliTests = []string{
	"",
	"this is not isqli",
	"ascii(substring(version() from 1 for 1))",
	"this\nis a ' or ''='\nsql injection",
}

func FuzzSQLi(f *testing.F) {
	for _, tc := range sqliTests {
		f.Add(tc)
	}
	sqli := &detectSQLi{}
	waf := corazawaf.NewWAF()
	f.Fuzz(func(t *testing.T, tc string) {
		tx := waf.NewTransaction()
		defer tx.Close()
		_ = sqli.Evaluate(tx, tc)
	})
}

// TestSQLiLongValues is a function test because it needs values larger than a testdata row.
func TestSQLiLongValues(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{"payload at the start", "' or 1=1-- " + strings.Repeat("a ", 100000), true},
		{"payload in the middle", strings.Repeat("a ", 50000) + "' or 1=1-- " + strings.Repeat("a ", 50000), true},
		{"payload at the end", strings.Repeat("a ", 100000) + "' or 1=1-- ", true},
		{"payload split by padding longer than 16 KiB", "1' OR " + strings.Repeat(" ", 20000) + "'1'='1", true},
		{"benign long value", strings.Repeat("hello world ", 100000), false},
		// 1 MiB of keywords joined by dots took minutes before the value was inspected in windows.
		{"keywords joined by dots", strings.Repeat("DIV.", 256*1024), false},
		{"types joined by backquote and dot", strings.Repeat("int``.", 170*1024), false},
		{"payload after a cut word that opens a backquote", "`" + strings.Repeat("a.", 1000) + "`#1 union select 1,2--", true},
		// A short value is inspected as written, even with a word dense in delimiters.
		{"short value with a costly word", "1 and from`.1..from..1..1..1..1..1..1..1..1..1..1..1..1..1...1..1..tables.if.into.1..1..1..true`from.as`1..1..1..1..1..1..1..1..1..1..1..1..1..1..1..1e1`.1..1..utf8 ", true},
		{"short costly word kept when a longer one is cut", "1 and from`.1..from..1..1..1..1..1..1..1..1..1..1..1..1..1...1..1..tables.if.into.1..1..1..true`from.as`1..1..1..1..1..1..1..1..1..1..1..1..1..1..1..1e1`.1..1..utf8 " + strings.Repeat("a.", 730), true},
	}
	waf := corazawaf.NewWAF()
	sqli := &detectSQLi{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer tx.Close()
			start := time.Now()
			if got := sqli.Evaluate(tx, tc.value); got != tc.want {
				t.Errorf("Evaluate = %t, want %t", got, tc.want)
			}
			if d := time.Since(start); d > 30*time.Second {
				t.Errorf("Evaluate took %s", d)
			}
		})
	}
}
