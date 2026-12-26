// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestRemoveComments(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		changed bool
	}{
		{
			name:    "no comments",
			input:   "hello world",
			want:    "hello world",
			changed: false,
		},
		{
			name:    "partial comment delimiters",
			input:   "a/b*/c-d<!-e",
			want:    "a/b*/c-d<!-e",
			changed: false,
		},
		{
			name:    "c-style comment",
			input:   "hello /* comment */ world",
			want:    "hello  world",
			changed: true,
		},
		{
			name:    "html comment",
			input:   "hello <!-- comment --> world",
			want:    "hello  world",
			changed: true,
		},
		{
			name:    "c-style comment only",
			input:   "/* comment */",
			want:    "",
			changed: true,
		},
		{
			name:    "html comment only",
			input:   "<!-- comment -->",
			want:    "",
			changed: true,
		},
		{
			name:    "unclosed c-style comment",
			input:   "hello /* unclosed",
			want:    "hello  ",
			changed: true,
		},
		{
			name:    "unclosed html comment",
			input:   "hello <!-- unclosed",
			want:    "hello  ",
			changed: true,
		},
		{
			name:    "double dash comment ends at line feed",
			input:   "1 -- x\nUNION",
			want:    "1 \nUNION",
			changed: true,
		},
		{
			name:    "hash comment ends at line feed",
			input:   "1 # x\nUNION",
			want:    "1 \nUNION",
			changed: true,
		},
		{
			name:    "line comment then block comment",
			input:   "a -- x\nb/**/c",
			want:    "a \nbc",
			changed: true,
		},
		{
			name:    "second line comment",
			input:   "a#x\nb--y\nc",
			want:    "a\nb\nc",
			changed: true,
		},
		{
			name:    "carriage return does not end a line comment",
			input:   "a -- x\rb",
			want:    "a ",
			changed: true,
		},
		{
			name:    "comment marker inside block comment is skipped",
			input:   "a/* -- */b\nc",
			want:    "ab\nc",
			changed: true,
		},
		{
			name:    "double dash",
			input:   "hello -- rest",
			want:    "hello ",
			changed: true,
		},
		{
			name:    "hash comment",
			input:   "hello # rest",
			want:    "hello ",
			changed: true,
		},
		{
			name:    "two c-style comments in a row",
			input:   "1 UNION/**//**/SELECT x",
			want:    "1 UNIONSELECT x",
			changed: true,
		},
		{
			name:    "hash inside a second comment",
			input:   "a/**//*#*/b",
			want:    "ab",
			changed: true,
		},
		{
			name:    "two html comments in a row",
			input:   "a<!--x--><!--y-->b",
			want:    "ab",
			changed: true,
		},
		{
			name:    "hash comment right after a comment",
			input:   "a/*x*/# rest",
			want:    "a",
			changed: true,
		},
		{
			name:    "comment at the end",
			input:   "a/**/",
			want:    "a",
			changed: true,
		},
		{
			name:    "empty string",
			input:   "",
			want:    "",
			changed: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			have, changed, err := removeComments(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			if changed != tc.changed {
				t.Errorf("changed: want %t, have %t", tc.changed, changed)
			}
			if have != tc.want {
				t.Errorf("value: want %q, have %q", tc.want, have)
			}
		})
	}
}

func TestRemoveCommentsChar(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		changed bool
	}{
		{"empty", "", "", false},
		{"plain", "hello world", "hello world", false},
		{"partial delimiters", "a/b*c-d<!-e", "a/b*c-d<!-e", false},
		{"trailing slash", "abc/", "abc/", false},
		{"trailing asterisk", "abc*", "abc*", false},
		{"trailing dash", "abc-", "abc-", false},
		{"trailing partial html", "abc<!-", "abc<!-", false},
		{"block close only", "hello */ world", "hello  world", true},
		{"double dash at end", "hello --", "hello ", true},
		{"partial before match", "a/b*c-d<!-e#f", "a/b*c-d<!-ef", true},
		{"all comment tokens", "a/*b*/c<!--d-->e--f#g", "abcdefg", true},
		{"compacted output", "a########", "a", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			have, changed, err := removeCommentsChar(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			if changed != tc.changed || have != tc.want {
				t.Errorf("removeCommentsChar(%q) = (%q, %t), want (%q, %t)", tc.input, have, changed, tc.want, tc.changed)
			}
		})
	}
}
