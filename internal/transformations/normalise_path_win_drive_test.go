// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestNormalisePathWinDriveRelative(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		changed bool
	}{
		{"drive then dots", `C:..\secret.txt`, "C:../secret.txt", true},
		{"drive then two levels", `C:..\..\secret.txt`, "C:../../secret.txt", true},
		{"drive then dot then dots", `C:.\..\secret.txt`, "C:../secret.txt", true},
		{"drive then dots only", `C:..`, "C:..", false},
		{"drive then name with dot", `C:foo.`, "C:foo", true},
		{"drive then name", `C:foo\bar`, "C:foo/bar", true},
		{"lower case drive", `c:..\x`, "c:../x", true},
		{"absolute path unchanged", `C:\a\b`, "C:/a/b", true},
		{"absolute path with dots", `C:\..\x`, "x", true},
		{"no drive", `..\x`, "../x", true},
		// A non-letter prefix is never a drive, so splitRelativeDrive leaves
		// "1:.." whole; it is a middle segment, so only its trailing dots go.
		{"colon not after a letter", `1:..\x`, "1:/x", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ch, err := normalisePathWin(tc.input)
			if err != nil || got != tc.want || ch != tc.changed {
				t.Errorf("%q: got %q %v, want %q %v", tc.input, got, ch, tc.want, tc.changed)
			}
		})
	}
}
