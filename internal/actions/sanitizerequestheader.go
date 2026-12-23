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
// Keeps the value of the named request header out of the audit log and out of error log
// lines written from this rule on. It is replaced by the fixed mask `**sanitized**` in the
// request headers, and in the message and log data of a rule when they are expanded from
// it. Sanitizing Cookie covers REQUEST_COOKIES as well. The response body is searched for
// the value. Rules still inspect the original value, and the debug log is not changed.
//
// Example:
// ```seclang
// SecAction "phase:1,nolog,pass,id:135,sanitizeRequestHeader:Authorization"
// ```
type sanitizeRequestHeaderFn struct {
	name string
}

func (a *sanitizeRequestHeaderFn) Init(_ plugintypes.RuleMetadata, data string) error {
	if len(data) == 0 {
		return ErrMissingArguments
	}
	a.name = data
	return nil
}

func (a *sanitizeRequestHeaderFn) Evaluate(_ plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	tx.(*corazawaf.Transaction).SanitizeRequestHeader(a.name)
}

func (a *sanitizeRequestHeaderFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func sanitizeRequestHeader() plugintypes.Action {
	return &sanitizeRequestHeaderFn{}
}

var (
	_ plugintypes.Action = &sanitizeRequestHeaderFn{}
	_ ruleActionWrapper  = sanitizeRequestHeader
)
