// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"strings"

	"golang.org/x/net/html"
)

func htmlEntityDecode(data string) (string, bool, error) {
	if strings.IndexByte(data, '&') == -1 {
		return data, false, nil
	}
	normalized := normalizeCoreHTMLEntityCase(data)
	transformedData := html.UnescapeString(normalized)
	// Compare the values, not their lengths: &nGt; and &nLt; decode one byte
	// longer, so a padded value can decode to a different string of the same length.
	return transformedData, transformedData != data, nil
}

// normalizeCoreHTMLEntityCase lowercases mixed-case spellings of the five core
// named entities that ModSecurity compares case-insensitively (lt, gt, amp,
// quot, nbsp) so golang.org/x/net/html.UnescapeString decodes them regardless
// of case, while leaving all other HTML5 entities and numeric references intact.
func normalizeCoreHTMLEntityCase(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '&' {
			continue
		}
		start := i + 1
		end := start
		for end < len(s) && isASCIIAlpha(s[end]) {
			end++
		}
		n := end - start
		if n < 2 || n > 4 {
			continue
		}
		hasSemicolon := end < len(s) && s[end] == ';'
		// Without a semicolon, html.UnescapeString only decodes legacy
		// entities (lt, gt, amp, quot) when not followed by an ASCII
		// alphanumeric or '='; nbsp requires a semicolon.
		if !hasSemicolon && end < len(s) && (isASCIIDigit(s[end]) || s[end] == '=') {
			continue
		}
		name := s[start:end]
		var lower string
		switch n {
		case 2:
			if strings.EqualFold(name, "lt") {
				lower = "lt"
			} else if strings.EqualFold(name, "gt") {
				lower = "gt"
			}
		case 3:
			if strings.EqualFold(name, "amp") {
				lower = "amp"
			}
		case 4:
			if strings.EqualFold(name, "quot") {
				lower = "quot"
			} else if hasSemicolon && strings.EqualFold(name, "nbsp") {
				lower = "nbsp"
			}
		}
		if lower == "" || name == lower {
			continue
		}
		if b.Len() == 0 {
			b.Grow(len(s))
		}
		b.WriteString(s[last:start])
		b.WriteString(lower)
		last = end
		i = end - 1
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
