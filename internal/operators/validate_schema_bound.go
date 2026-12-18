//go:build !tinygo && !coraza.disabled_operators.validateSchema

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

// maxSchemaValues bounds the values (members and items, at any depth) that
// @validateSchema checks when SecArgumentsLimit is not available.
const maxSchemaValues = 100000

// tooManyValues reports whether v holds more than limit values.
func tooManyValues(v any, limit int) bool {
	n := 0
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			n += len(x)
			if n > limit {
				return true
			}
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		case []any:
			n += len(x)
			if n > limit {
				return true
			}
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}
