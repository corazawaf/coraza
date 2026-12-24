// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "github.com/corazawaf/coraza/v3/internal/strings"

func lowerCase(data string) (string, bool, error) {
	// Only ASCII letters change; every other byte is kept as it is.
	for i := 0; i < len(data); i++ {
		if data[i] >= 'A' && data[i] <= 'Z' {
			res := []byte(data)
			for j := i; j < len(res); j++ {
				if b := res[j]; b >= 'A' && b <= 'Z' {
					res[j] = b + 32
				}
			}
			return strings.WrapUnsafe(res), true, nil
		}
	}
	return data, false, nil
}
