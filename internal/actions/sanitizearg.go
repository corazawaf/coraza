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
// Keeps the value of the named request parameter out of the audit log and out of error log
// lines written from this rule on. It is replaced by the fixed mask `**sanitized**` in the
// request line, the arguments and the request body, and in the message and log data of a
// rule when they are expanded from it. A JSON body that cannot be parsed, and a multipart
// body that has the parameter, are masked whole. The response body is searched for the
// value. Another parameter with the same value is not masked.
//
// Parameter names are compared case-insensitively. The parameters of a JSON body start with
// `json.`, so `{"password":"x"}` needs `sanitizeArg:json.password`, which also covers an
// array or object of that name. Rules still inspect the original value, and the debug log
// is not changed.
//
// Example:
// ```seclang
// # Never log passwords
// SecAction "nolog,phase:2,id:131,sanitizeArg:password,sanitizeArg:newPassword,sanitizeArg:oldPassword"
// ```
type sanitizeArgFn struct {
	name string
}

func (a *sanitizeArgFn) Init(_ plugintypes.RuleMetadata, data string) error {
	if len(data) == 0 {
		return ErrMissingArguments
	}
	a.name = data
	return nil
}

func (a *sanitizeArgFn) Evaluate(_ plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	tx.(*corazawaf.Transaction).SanitizeArg(a.name)
}

func (a *sanitizeArgFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func sanitizeArg() plugintypes.Action {
	return &sanitizeArgFn{}
}

var (
	_ plugintypes.Action = &sanitizeArgFn{}
	_ ruleActionWrapper  = sanitizeArg
)
