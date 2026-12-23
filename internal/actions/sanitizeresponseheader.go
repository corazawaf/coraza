// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// Action Group: Non-disruptive
//
// Description:
// Keeps the value of the named response header out of the audit log and out of error log
// lines written from this rule on. It is replaced by the fixed mask `**sanitized**` in the
// response headers, and in the message and log data of a rule when they are expanded from
// it. The response body is searched for the value, and for the cookie that a sanitized
// Set-Cookie sets. Rules still inspect the original value, and the debug log is not changed.
//
// Example:
// ```seclang
// SecAction "phase:3,nolog,pass,id:136,sanitizeResponseHeader:Set-Cookie"
// ```
type sanitizeResponseHeaderFn struct {
	name string
}

func (a *sanitizeResponseHeaderFn) Init(_ plugintypes.RuleMetadata, data string) error {
	if len(data) == 0 {
		return ErrMissingArguments
	}
	a.name = data
	return nil
}

func (a *sanitizeResponseHeaderFn) Evaluate(_ plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	tx.(*corazawaf.Transaction).SanitizeResponseHeader(a.name)
}

func (a *sanitizeResponseHeaderFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func sanitizeResponseHeader() plugintypes.Action {
	return &sanitizeResponseHeaderFn{}
}

var (
	_ plugintypes.Action = &sanitizeResponseHeaderFn{}
	_ ruleActionWrapper  = sanitizeResponseHeader
)
