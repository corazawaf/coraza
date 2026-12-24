// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.strmatch

package operators

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Performs case-sensitive substring matching to check if the parameter string appears anywhere in the input.
// This operator is compatible with ModSecurity's @strmatch operator. Supports macro expansion for dynamic string matching.
// To perform case-insensitive matching, use the t:lowercase transformation.
//
// Arguments:
// String to search for within the input. Supports variable expansion using %{VAR} syntax.
// Without a macro, the string may use the |hex| notation of @pm, e.g. "|0d 0a|"; a malformed hex
// part leaves the string as written. With a macro, the string is used as written.
//
// Returns:
// true if the parameter string is found anywhere in the input, false otherwise
//
// Example:
// ```seclang
// # Block requests with WebZIP user agent
// SecRule REQUEST_HEADERS:User-Agent "@strmatch WebZIP" "id:1,deny"
//
// # Detect suspicious patterns in URI
// SecRule REQUEST_URI "@strmatch ../../../" "id:2,deny,log"
// ```
type strmatch struct {
	data macro.Macro
	// literal is the argument with its |hex| notation decoded, used when the
	// argument holds no macro.
	literal string
}

var _ plugintypes.Operator = (*strmatch)(nil)

func newStrmatch(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	m, err := macro.NewMacro(data)
	if err != nil {
		return nil, err
	}
	if e, ok := m.(interface{ IsExpandable() bool }); ok && !e.IsExpandable() {
		// The decoded bytes are matched as they are, never read as a macro.
		return &strmatch{literal: decodeHexPhrase(data)}, nil
	}
	return &strmatch{data: m}, nil
}

func (o *strmatch) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if o.data == nil {
		return containsLinear(value, o.literal)
	}
	data, ok := expandFitting(o.data, tx, len(value), false)
	return ok && containsLinear(value, data)
}

func init() {
	Register("strmatch", newStrmatch)
}
