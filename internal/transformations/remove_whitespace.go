// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/internal/strings"
)

// removeWhitespace removes all whitespace characters from input.
func removeWhitespace(data string) (string, bool, error) {
	for i, r := range data {
		if unicode.IsSpace(r) || data[i] == rawNBSP {
			return doRemoveWhitespace(data, i), true, nil
		}
	}
	return data, false, nil
}

// doRemoveWhitespace drops whitespace from pos on and copies every other byte as it is.
func doRemoveWhitespace(input string, pos int) string {
	ret := make([]byte, pos, len(input))
	copy(ret, input[:pos])
	for i := pos; i < len(input); {
		r, size := utf8.DecodeRuneInString(input[i:])
		if !unicode.IsSpace(r) && input[i] != rawNBSP {
			ret = append(ret, input[i:i+size]...)
		}
		i += size
	}
	return strings.WrapUnsafe(ret)
}
