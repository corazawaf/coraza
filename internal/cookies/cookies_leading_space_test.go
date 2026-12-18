// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package cookies

import (
	"reflect"
	"testing"
)

func TestParseCookiesLeadingSpace(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want map[string][]string
	}{
		{"LeadingSpaceKeepsBothReadings", "a= x y", map[string][]string{"a": {"x y", " x y"}}},
		{"TwoSpaces", "a=  x", map[string][]string{"a": {"x", "  x"}}},
		{"NoLeadingSpace", "a=x y", map[string][]string{"a": {"x y"}}},
		{"TabAfterSpaceNotKept", "a= \tx", map[string][]string{"a": {"x"}}},
		{"InnerCTLNotKept", "a= x\vy", map[string][]string{"a": {"x\vy"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ParseCookies(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseCookies(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
