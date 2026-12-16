// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"errors"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Action Group: Non-disruptive
//
// Description:
// Creates, removes, and updates environment variables that can be accessed by the implementation.
// The value is stored in the transaction's ENV collection; the process environment is not modified.
// A NUL byte in the value is kept as-is in the collection and escaped as the four characters \x00
// when exported to an external process (see @inspectFile).
// > In a trained rule, the action will be executed when an individual rule matches (not the entire chain).
//
// Example:
// ```seclang
// SecRule RESPONSE_HEADERS:/Set-Cookie2?/ "(?i:(j?sessionid|(php)?sessid|(asp|jserv|jw)?session[-_]?(id)?|cf(id|token)|sid))" "phase:3,t:none,pass,id:139,nolog,setvar:tx.sessionid=%{matched_var}"
// SecRule TX:SESSIONID "!(?i:\;? ?httponly;?)" "phase:3,id:140,t:none,setenv:httponly_cookie=%{matched_var},pass,log,auditlog,msg:'AppDefect: Missing HttpOnly Cookie Flag.'"
//
// # In Apache
// Header set Set-Cookie "%{httponly_cookie}e; HTTPOnly" env=httponly_cookie
// ```
type setenvFn struct {
	key   macro.Macro
	value macro.Macro
	// rest is the part of the value after its own leading %{ENV.key}, if any.
	rest macro.Macro
}

func (a *setenvFn) Init(_ plugintypes.RuleMetadata, data string) error {
	if len(data) == 0 {
		return ErrMissingArguments
	}

	key, val, ok := strings.Cut(data, "=")
	if !ok {
		return ErrInvalidKVArguments
	}

	if len(key) == 0 {
		return errors.New("missing env key")
	}

	if len(val) == 0 {
		return errors.New("missing env value")
	}

	k, err := macro.NewMacro(key)
	if err != nil {
		return err
	}
	m, err := macro.NewMacro(val)
	if err != nil {
		return err
	}
	a.key = k
	a.value = m
	self := "%{env." + key + "}"
	if len(val) > len(self) && strings.EqualFold(val[:len(self)], self) {
		a.rest, err = macro.NewMacro(val[len(self):])
		if err != nil {
			return err
		}
	}
	return nil
}

func (a *setenvFn) Evaluate(_ plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	// The value stays in the transaction's ENV collection; it is not exported
	// to the process, which kept every intermediate value for good.
	k := a.key.Expand(tx)
	env := tx.Variables().Env()
	if a.rest != nil {
		if len(env.Get(k)) == 0 {
			env.Set(k, []string{a.rest.Expand(tx)})
			return
		}
		if ap, ok := env.(appender); ok {
			ap.Append(k, a.rest.Expand(tx))
			return
		}
	}
	env.Set(k, []string{a.value.Expand(tx)})
}

func (a *setenvFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func setenv() plugintypes.Action {
	return &setenvFn{}
}

var (
	_ plugintypes.Action = &setenvFn{}
	_ ruleActionWrapper  = setenv
)

// appender is implemented by collections that can extend a value without copying it.
type appender interface {
	Append(key, rest string)
}
