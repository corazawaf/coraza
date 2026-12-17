// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"path"
	"strings"
)

func normalisePath(data string) (string, bool, error) {
	leng := len(data)
	if leng < 1 {
		return data, false, nil
	}
	// SecLang paths use slash separators on every platform.
	clean := path.Clean(data)
	if clean == "." {
		return "", true, nil
	}
	// Keep a trailing separator as ModSecurity does, except for the root,
	// which path.Clean already returns as "/". A rooted path ending in a "."
	// or ".." segment names a directory too (RFC 3986 5.2.4 turns a final
	// "/." or "/.." into "/"), so keep the slash Clean drops there as well.
	if (data[len(data)-1] == '/' && clean != "/") ||
		(data[0] == '/' && clean != "/" && (strings.HasSuffix(data, "/.") || strings.HasSuffix(data, "/.."))) {
		result := clean + "/"
		return result, data != result, nil
	}
	return clean, data != clean, nil
}
