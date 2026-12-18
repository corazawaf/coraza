// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func TestXMLAttributeWhitespaceNormalization(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"lf", "<a b='x\ny'/>", []string{"x\ny", "x y"}},
		{"cr", "<a b='x\ry'/>", []string{"x\ny", "x y"}},
		{"crlf", "<a b='x\r\ny'/>", []string{"x\ny", "x y"}},
		{"tab", "<a b='x\ty'/>", []string{"x\ty", "x y"}},
		{"reference", "<a b='x&#10;y'/>", []string{"x\ny"}},
		{"mixed", "<a b='x\n&#10;y' c='z'/>", []string{"x\n\ny", "z", "x \ny"}},
		{"plain", "<a b='x y'/>", []string{"x y"}},
		{"text", "<a b='1'>x\ny</a>", []string{"1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// one byte per read covers a CRLF split across reads
			got, _, err := readXML(iotest.OneByteReader(strings.NewReader(tc.input)))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
