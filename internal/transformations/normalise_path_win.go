// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"strings"
)

func normalisePathWin(data string) (string, bool, error) {
	if len(data) < 1 {
		return data, false, nil
	}
	original := data

	// A drive letter directly followed by a name or dots ("C:..\x") is
	// relative to the drive's current directory. Hold it out so the ".."
	// is not taken for part of one component name. Absolute "C:\..\x"
	// intentionally passes through unchanged to match existing behavior.
	drive, rest := splitRelativeDrive(strings.ReplaceAll(data, "\\", "/"))

	// Strip trailing dots/spaces before the first normalisePath pass so
	// spaced dot segments (for example, "public\.. \..\secret") collapse
	// as real "." / ".." segments rather than cancelling a later "..".
	rest = stripWindowsTrailingDotsAndSpaces(rest)
	clean, _, err := normalisePath(rest)
	if err != nil {
		return clean, false, err
	}

	// Windows resolves an NTFS Alternate Data Stream suffix ("file:stream",
	// "file::$DATA") against the base file, and silently strips trailing
	// dots and spaces from every path component before resolving it
	// ("file.txt.", "file.txt " both open "file.txt"). Neither is a no-op
	// for a WAF: a rule matching a blocklisted filename/extension against
	// the normalized path can be defeated by appending either, while
	// Windows/IIS still resolves the request to the exact blocked resource.
	// Iterate until stable because stripping dots/spaces, stripping ADS
	// suffixes, and collapsing newly exposed "." / ".." segments can each
	// reveal work for the others (for example, "dir::$INDEX_ALLOCATION./x",
	// "file.txt. :s", "public\..::$INDEX_ALLOCATION\secret\web.config",
	// "/web.config:stream/. ").
	stripped := drive + clean
	for range 4 {
		d, r := splitRelativeDrive(stripped)
		d, r = splitRelativeDrive(stripWindowsADS(d + stripWindowsTrailingDotsAndSpaces(r)))
		next := d + stripWindowsTrailingDotsAndSpaces(r)
		d, r = splitRelativeDrive(next)
		renorm, _, err := normalisePath(r)
		if err != nil {
			return renorm, false, err
		}
		next = d + renorm
		if next == stripped {
			break
		}
		stripped = next
	}

	// Compare against the true original input rather than reusing
	// normalisePath's own changed flag, which only sees the
	// already-slash-converted string and so misses a pure backslash-only
	// path (no other change needed) as "unchanged".
	return stripped, original != stripped, nil
}

// splitRelativeDrive splits a leading "X:" off when it is followed by
// something other than a separator; otherwise it returns data unchanged.
func splitRelativeDrive(data string) (string, string) {
	if len(data) > 2 && data[1] == ':' && isASCIILetter(data[0]) && data[2] != '/' {
		return data[:2], data[2:]
	}
	return "", data
}

// stripWindowsADS truncates the last path segment at its first ':',
// mirroring how Windows resolves an Alternate Data Stream suffix
// ("file.txt::$DATA" or "file.txt:hidden" both open "file.txt"'s data), and
// removes a directory index stream suffix ("::$INDEX_ALLOCATION",
// ":$I30:$INDEX_ALLOCATION") from the other segments. A data stream has no
// children, so any other colon in a middle segment stays. A leading drive
// letter ("C:/...") is left untouched.
func stripWindowsADS(data string) string {
	prefix := ""
	if len(data) >= 2 && data[1] == ':' && isASCIILetter(data[0]) {
		prefix, data = data[:2], data[2:]
	}

	// normalisePath preserves a trailing separator, which would otherwise
	// push the ADS-bearing component out of "last segment" position and
	// leave the colon-truncation below looking at an empty final segment.
	trailingSlash := ""
	if len(data) > 0 && data[len(data)-1] == '/' {
		trailingSlash, data = "/", data[:len(data)-1]
	}

	if strings.IndexByte(data, ':') < 0 {
		return prefix + data + trailingSlash
	}

	var buf strings.Builder
	buf.Grow(len(data))
	for start := 0; start <= len(data); {
		end := len(data)
		if idx := strings.IndexByte(data[start:], '/'); idx >= 0 {
			end = start + idx
		}
		seg := data[start:end]
		if end == len(data) {
			if colon := strings.IndexByte(seg, ':'); colon >= 0 {
				seg = seg[:colon]
			}
		} else {
			seg = trimDirectoryStream(seg)
		}
		if start > 0 {
			buf.WriteByte('/')
		}
		buf.WriteString(seg)
		start = end + 1
	}

	return prefix + buf.String() + trailingSlash
}

// trimDirectoryStream removes a directory index stream suffix, which Windows
// resolves to the directory itself.
func trimDirectoryStream(seg string) string {
	for _, suffix := range [...]string{"::$INDEX_ALLOCATION", ":$I30:$INDEX_ALLOCATION"} {
		if n := len(seg) - len(suffix); n >= 0 && strings.EqualFold(seg[n:], suffix) {
			return seg[:n]
		}
	}
	return seg
}

// stripWindowsTrailingDotsAndSpaces mimics the Windows API (CreateFile et
// al.), which silently strips trailing '.' and ' ' from every path
// component before resolving it. A component that is entirely dots (".",
// "..", a leading ".." that path.Clean couldn't resolve further, or an
// empty component from a repeated "/") is left untouched -- those are
// navigation syntax, not a filename to canonicalize. A component that
// trims down to nothing (e.g. " ") is dropped entirely, matching how
// Windows resolves it, rather than left as an empty component.
func stripWindowsTrailingDotsAndSpaces(data string) string {
	if !hasTrimmableComponent(data) {
		return data
	}

	var buf strings.Builder
	buf.Grow(len(data))
	start := 0
	wroteAny := false
	lead := false
	for i := 0; i <= len(data); i++ {
		if i != len(data) && data[i] != '/' {
			continue
		}
		seg := data[start:i]
		start = i + 1

		if !isAllDots(seg) {
			// Preserve "." / ".." (and all-dot segments) when only trailing spaces
			// follow them (e.g. ".. " -> "..", ". " -> "."), instead of stripping
			// the dots away with TrimRight(seg, ". ").
			noSpaces := strings.TrimRight(seg, " ")
			if noSpaces != "" && isAllDots(noSpaces) {
				seg = noSpaces
			} else {
				trimmed := strings.TrimRight(seg, ". ")
				if trimmed == "" {
					// The component was entirely spaces (e.g. " "):
					// Windows drops it rather than resolving to an empty
					// component, which would otherwise surface as "//".
					// A blank first or last part still leaves its slash.
					if i != len(data) && !wroteAny {
						lead = true
					} else if i == len(data) && (wroteAny || lead) {
						buf.WriteByte('/')
					}
					continue
				}
				seg = trimmed
			}
		}

		if wroteAny || lead {
			buf.WriteByte('/')
		}
		buf.WriteString(seg)
		wroteAny = true
	}
	return buf.String()
}

// hasTrimmableComponent reports whether any path component in data ends in
// '.' or ' ' and isn't itself all dots, without allocating.
func hasTrimmableComponent(data string) bool {
	start := 0
	for i := 0; i <= len(data); i++ {
		if i != len(data) && data[i] != '/' {
			continue
		}
		seg := data[start:i]
		if !isAllDots(seg) {
			if last := seg[len(seg)-1]; last == '.' || last == ' ' {
				return true
			}
		}
		start = i + 1
	}
	return false
}

func isAllDots(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '.' {
			return false
		}
	}
	return true
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
