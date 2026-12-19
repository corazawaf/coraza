// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"github.com/corazawaf/coraza/v3/internal/strings"
)

// hexDecode decodes the input pair by pair, like ModSecurity's hex_decode.
// A dangling last character is dropped and non-hex characters are not checked.
func hexDecode(data string) (string, bool, error) {
	dst := make([]byte, len(data)/2)
	for i := range dst {
		dst[i] = strings.X2c(data[i*2:])
	}

	return strings.WrapUnsafe(dst), true, nil
}
