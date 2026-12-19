// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.regex_multiline

package operators

// coraza.rule.regex_multiline restores the pre-v3.9.0 default: @rx compiles every pattern
// with (?m), so ^ and $ also match at each line break. See ADR-0076.
var shouldNotUseMultilineRegexesOperatorByDefault = false
