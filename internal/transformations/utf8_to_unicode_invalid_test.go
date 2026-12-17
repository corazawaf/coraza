// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestUTF8ToUnicodeInvalidBytes(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		changed bool
	}{
		{"lone continuation byte", "x\xa0y", "x\xa0y", false},
		{"lone lead byte", "x\xc3", "x\xc3", false},
		{"truncated sequence", "x\xe2\x82", "x\xe2\x82", false},
		{"invalid byte and valid char", "\xa0\xc3\xa9", "\xa0%u00e9", true},
		{"valid char then invalid byte", "\xc3\xa9\xff", "%u00e9\xff", true},
		{"real U+FFFD", "\xef\xbf\xbd", "%ufffd", true},
		{"valid char", "\xc3\xa9", "%u00e9", true},
		{"ascii", "abc", "abc", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ch, err := utf8ToUnicode(tc.input)
			if err != nil || got != tc.want || ch != tc.changed {
				t.Errorf("%q: got %q %v, want %q %v", tc.input, got, ch, tc.want, tc.changed)
			}
		})
	}
}
