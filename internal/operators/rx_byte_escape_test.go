// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"regexp"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRxByteEscapes(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		input   string
		want    bool
	}{
		{"hex bytes of a valid sequence", `\xe2\x80\xa8`, "a\xe2\x80\xa8b", true},
		{"hex bytes, other input", `\xe2\x80\xa8`, "abc", false},
		{"octal bytes of a valid sequence", `\342\200\250`, "a\xe2\x80\xa8b", true},
		{"octal bytes, other input", `\342\200\250`, "abc", false},
		{"braced hex bytes", `\x{e2}\x{80}\x{a8}`, "a\xe2\x80\xa8b", true},
		{"octal single high byte", `\377`, "a\xffb", true},
		{"octal ascii", `\101`, "xAx", true},
		{"hex code point stays a code point", `\x{00e9}`, "café", true},
		{"plain pattern", `abc`, "xabcx", true},
		{"braced hex bytes, serialized-object prefix", `\x{ac}\x{ed}\x{00}\x{05}`, "\xac\xed\x00\x05t\x00\x04test", true},
		{"braced hex bytes, serialized-object prefix, other input", `\x{ac}\x{ed}\x{00}\x{05}`, "\xac\xed\x00t\x00\x04test", false},
		{"braced and unbraced hex in a class", `\x{bc}[^\x{be}>]*[\x{be}>]`, "\xbcfoo\xbe", true},
		{"braced and unbraced hex in a class, no binary bytes", `\x{bc}[^\x{be}>]*[\x{be}>]`, "no binary bytes here", false},
		{"CRS 941310 main pattern, first alternative", `\x{bc}[^>\x{be}]*[>\x{be}]|<[^\x{be}]*\x{be}`, "\xbctest\xbe", true},
		{"CRS 941310 main pattern, second alternative", `\x{bc}[^>\x{be}]*[>\x{be}]|<[^\x{be}]*\x{be}`, "<test\xbe", true},
		{"CRS 941310 main pattern, clean input", `\x{bc}[^>\x{be}]*[>\x{be}]|<[^\x{be}]*\x{be}`, "clean input", false},
		{"unbraced then braced hex", `\xac\x{ed}`, "\xac\xed", true},
		{"escaped backslash, then text", `^\\x80.$`, `\x80é`, true},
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

func TestMatchesArbitraryBytesOctal(t *testing.T) {
	tests := []struct {
		expr string
		want bool
	}{
		{`\342\200\250`, true},
		{`\377`, true},
		{`\101`, false},
		{`\0`, false},
		{`\x{00e9}`, false},
		{`\x{1F600}`, false},
	}
	for _, tc := range tests {
		if got := matchesArbitraryBytes(tc.expr); got != tc.want {
			t.Errorf("matchesArbitraryBytes(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

func TestMatchesArbitraryBytes(t *testing.T) {
	tests := []struct {
		name string
		expr string
		want bool
	}{
		// No hex escapes
		{"plain ascii", `hello`, false},
		{"empty string", ``, false},
		{"only backslash escapes", `\d+\s*\w`, false},

		// Unbraced hex escapes (\xNN)
		{"unbraced non-utf8", `\xac\xed`, true},
		{"unbraced utf8", `\x41\x42`, false}, // A, B

		// Braced hex escapes (\x{NN})
		{"braced non-utf8", `\x{ac}\x{ed}`, true},
		{"braced utf8", `\x{41}\x{42}`, false},
		{"braced single hex digit", `\x{a}`, false}, // 0x0a is valid utf8 (newline)
		{"braced single hex digit non-utf8", `\x{80}`, true},
		{"braced uppercase hex", `\x{BC}\x{BE}`, true},
		{"braced multi-byte unicode codepoint", `\x{00e9}`, false}, // é - valid utf8

		// Mixed braced and unbraced
		{"mixed braced and unbraced non-utf8", `\xbc[^\x{be}>]`, true},
		{"mixed unbraced and braced non-utf8", `\x{bc}[^\xbe>]`, true},

		// Patterns resembling CRS 941310 v4.25.0
		{"CRS 941310 main pattern", `\x{bc}[^>\x{be}]*[>\x{be}]|<[^\x{be}]*\x{be}`, true},
		{"CRS 941310 chained pattern", `\x{bc}[\s\x0b]*/[\s\x0b]*[^>\x{be}]*[>\x{be}]|<[\s\x0b]*/[\s\x0b]*[^\x{be}]*\x{be}`, true},

		// Edge cases
		{"backslash at end", `test\`, false},
		{"backslash x at end", `test\x`, false},
		{"truncated braced hex no closing brace", `\x{bc`, false},
		{"empty braces", `\x{}`, false},
		{"braced hex with surrounding text", `foo\x{ff}bar`, true},
		{"backslash not followed by x", `\n\t\r`, false},
		{"escaped backslash", `\\x80`, false},
		{"escaped backslash, octal", `\\200`, false},
		{"escaped backslash before a byte escape", `\\\x80`, true},
		{"quoted text", `\Q\x80\E`, false},
		{"quoted text not closed", `\Q\x80`, false},
		{"byte escape after quoted text", `\Qa\E\x80`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchesArbitraryBytes(tc.expr); got != tc.want {
				t.Errorf("matchesArbitraryBytes(%q) = %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
}

func BenchmarkRxCapture(b *testing.B) {
	pattern := `(?sm)^/api/v(\d+)/users/(\w+)/posts/(\d+)`
	input := "/api/v3/users/jptosso/posts/42"

	re := regexp.MustCompile(pattern)

	b.Run("FindStringSubmatch", func(b *testing.B) {
		for b.Loop() {
			match := re.FindStringSubmatch(input)
			if len(match) == 0 {
				b.Fatal("expected match")
			}
			_ = match[1]
		}
	})
	b.Run("FindStringSubmatchIndex", func(b *testing.B) {
		for b.Loop() {
			match := re.FindStringSubmatchIndex(input)
			if match == nil {
				b.Fatal("expected match")
			}
			_ = input[match[2]:match[3]]
		}
	})
}

func BenchmarkRxSubstringVsMatch(b *testing.B) {
	str := "hello world; heelloo Woorld; hello; heeeelloooo wooooooorld;hello world; heelloo Woorld; hello; heeeelloooo wooooooorld;hello world; heelloo Woorld; hello; heeeelloooo wooooooorld;hello world; heelloo Woorld; hello; heeeelloooo wooooooorld;hello world; heelloo Woorld; hello; heeeelloooo wooooooorld;hello world; heelloo Woorld; hello; heeeelloooo wooooooorld;hello world; heelloo Woorld; hello; heeeelloooo wooooooorld;"
	rx := regexp.MustCompile(`((h.*e.*l.*l.*o.*)|\d+)`)
	b.Run("Find all RX", func(b *testing.B) {
		rx.FindStringSubmatch(str)
	})
	b.Run("Find only first", func(b *testing.B) {
		rx.MatchString(str)
	})
	b.Run("Find only N", func(b *testing.B) {
		rx.FindAllString(str, 3)
	})
}
