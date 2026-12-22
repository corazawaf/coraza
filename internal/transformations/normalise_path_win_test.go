// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestNormalisePathWin(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{
			input: "",
			want:  "",
		},
		{
			input: `C:\inetpub\wwwroot\index.html`,
			want:  "C:/inetpub/wwwroot/index.html",
		},
		{
			input: `..\..\etc\passwd`,
			want:  "../../etc/passwd",
		},
		{
			input: `foo\..\bar`,
			want:  "bar",
		},
		// Windows silently strips trailing dots and spaces from every path
		// component before resolving it, and resolves an NTFS Alternate
		// Data Stream suffix ("file:stream", "file::$DATA") against the
		// base file. Neither was stripped, so a rule matching a
		// blocklisted filename/extension against the normalized path could
		// be defeated by appending either. See
		// https://github.com/corazawaf/coraza/issues/1656.
		{
			input: `C:\inetpub\wwwroot\web.config.`,
			want:  "C:/inetpub/wwwroot/web.config",
		},
		{
			input: `C:\inetpub\wwwroot\web.config `,
			want:  "C:/inetpub/wwwroot/web.config",
		},
		{
			input: `C:\inetpub\wwwroot\web.config::$DATA`,
			want:  "C:/inetpub/wwwroot/web.config",
		},
		{
			input: `C:\inetpub\wwwroot\web.config:hidden`,
			want:  "C:/inetpub/wwwroot/web.config",
		},
		{
			// A leading ".." run that path.Clean can't resolve further
			// must not be mistaken for a trailing-dot filename and
			// stripped away.
			input: `..\..\web.config.`,
			want:  "../../web.config",
		},
		{
			// A drive letter alone must not be misread as an ADS-suffixed
			// filename.
			input: `C:`,
			want:  "C:",
		},
		{
			// A trailing separator after an ADS suffix must not push the
			// ADS-bearing component out of "last segment" position and
			// bypass the colon truncation.
			input: `C:\path\web.config:$DATA\`,
			want:  "C:/path/web.config/",
		},
		{
			// A component that is entirely spaces trims down to nothing;
			// Windows drops it rather than resolving through an empty
			// component, which would otherwise surface as "//".
			input: `C:\ \file.txt`,
			want:  "C:/file.txt",
		},
		// A stream suffix on a middle component resolves to that component.
		{
			input: `.ssh::$INDEX_ALLOCATION\id_rsa`,
			want:  ".ssh/id_rsa",
		},
		{
			input: `.ssh::$index_allocation/id_rsa`,
			want:  ".ssh/id_rsa",
		},
		{
			input: `C:\windows::$INDEX_ALLOCATION\repair\setup.log`,
			want:  "C:/windows/repair/setup.log",
		},
		{
			input: `ab:s1\b:$I30:$INDEX_ALLOCATION\c:s2`,
			want:  "ab:s1/b/c",
		},
		// A colon in a middle segment that is not a directory stream stays.
		{
			input: `file:etc/passwd`,
			want:  "file:etc/passwd",
		},
		{
			input: `/C:/boot.ini`,
			want:  "/C:/boot.ini",
		},
		// Trailing dots and spaces hide neither a stream nor the last segment.
		{
			input: `a/file.txt::$DATA/ `,
			want:  "a/file.txt/",
		},
		{
			input: `dir::$INDEX_ALLOCATION./x`,
			want:  "dir/x",
		},
		{
			input: `file.txt. :s`,
			want:  "file.txt",
		},
		// Stripping trailing dots/spaces or NTFS directory streams can reveal
		// "." or ".." segments that must be collapsed by normalisePath.
		{
			input: `public\.. \secret\web.config`,
			want:  "secret/web.config",
		},
		{
			input: `public\. \web.config`,
			want:  "public/web.config",
		},
		{
			input: `public\..::$INDEX_ALLOCATION\secret\web.config`,
			want:  "secret/web.config",
		},
		{
			input: `C:\inetpub\wwwroot\.. \web.config`,
			want:  "C:/inetpub/web.config",
		},
		{
			input: `/a/b/.. :stream`,
			want:  "/a/",
		},
		{
			input: `public\.. \..\secret`,
			want:  "../secret",
		},
		{
			input: `/web.config:stream/. `,
			want:  "/web.config/",
		},
		{
			input: `C:\.. \secret`,
			want:  "secret",
		},
	}

	for _, tc := range tests {
		tt := tc
		t.Run(tt.input, func(t *testing.T) {
			have, changed, err := normalisePathWin(tt.input)
			if err != nil {
				t.Fatal(err)
			}
			wantChanged := tt.input != tt.want
			if changed != wantChanged {
				t.Errorf("input %q: changed = %t, want %t (have %q)", tt.input, changed, wantChanged, have)
			}
			if have != tt.want {
				t.Errorf("have %q, want %q", have, tt.want)
			}
		})
	}
}

func BenchmarkNormalisePathWin(b *testing.B) {
	tests := []string{
		"",
		`C:\inetpub\wwwroot\index.html`,
		`..\..\etc\passwd`,
		`C:\inetpub\wwwroot\web.config.`,
		`C:\inetpub\wwwroot\web.config::$DATA`,
	}

	for _, tc := range tests {
		tt := tc
		b.Run(tt, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, _, err := normalisePathWin(tt); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
