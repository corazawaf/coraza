// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"golang.org/x/net/html"
)

func htmlEntityDecode(data string) (string, bool, error) {
	transformedData := html.UnescapeString(data)
	// Compare the values, not their lengths: &nGt; and &nLt; decode one byte
	// longer, so a padded value can decode to a different string of the same length.
	return transformedData, transformedData != data, nil
}
