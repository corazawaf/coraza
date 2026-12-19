// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.regex_multiline

package operators

// By default ^ and $ in @rx match only at the start and end of the value, as in ModSecurity v2.
// A pattern that needs them per line writes (?m) itself. See ADR-0076.
var shouldNotUseMultilineRegexesOperatorByDefault = true
