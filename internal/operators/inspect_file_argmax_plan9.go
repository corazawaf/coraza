// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build plan9 && !tinygo && !coraza.disabled_operators.inspectFile

package operators

// isArgumentTooLong is not detected on plan9, which has no E2BIG.
func isArgumentTooLong(error) bool { return false }
