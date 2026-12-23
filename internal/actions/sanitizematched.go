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
// Prevents the matched variable from being logged to the audit log. When the variable that
// matched is a request argument (ARGS, ARGS_GET, ARGS_POST, ARGS_PATH or one of the *_NAMES
// collections), a request header or a response header, every byte of its value is replaced
// with an asterisk, exactly as sanitizeArg, sanitizeRequestHeader and sanitizeResponseHeader
// would. Other variables are ignored, as in ModSecurity v2. ModSecurity v2 only recognises
// ARGS and ARGS_NAMES among the argument collections; Coraza also accepts the GET, POST and
// PATH variants, which always refer to an argument.
//
// Example:
// ```seclang
// # Sanitize any argument that contains the word password in its name
// SecRule ARGS_NAMES "@contains password" "phase:2,id:132,nolog,pass,sanitizeMatched"
// ```
type sanitizeMatchedFn struct{}

func (a *sanitizeMatchedFn) Init(_ plugintypes.RuleMetadata, data string) error {
	if len(data) > 0 {
		return ErrUnexpectedArguments
	}
	return nil
}

func (a *sanitizeMatchedFn) Evaluate(r plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	if !tx.(*corazawaf.Transaction).SanitizeMatched() {
		tx.DebugLogger().Debug().
			Int("rule_id", r.ID()).
			Msg("sanitizeMatched ignored: the matched variable is not an argument or a header")
	}
}

func (a *sanitizeMatchedFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func sanitizeMatched() plugintypes.Action {
	return &sanitizeMatchedFn{}
}

var (
	_ plugintypes.Action = &sanitizeMatchedFn{}
	_ ruleActionWrapper  = sanitizeMatched
)
