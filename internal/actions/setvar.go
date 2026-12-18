// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"errors"
	"math"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Action Group: Non-disruptive
//
// Description:
// Creates, removes, or updates a variable. Variable names are **case-insensitive**.
//
// Example:
// ```seclang
// # Create a variable and set its value to 1 (usually used for setting flags)
// `setvar:TX.score`
//
// # Create a variable and initialize it at the same time,
// `setvar:TX.score=10`
//
// # Remove a variable, prefix the name with an exclamation mark
// `setvar:!TX.score`
//
// # Increase or decrease variable value, use + and - characters in front of a numerical value
// `setvar:TX.score=+5`
//
// # Example from OWASP CRS:
//
//	SecRule REQUEST_FILENAME|ARGS_NAMES|ARGS|XML:/* "\bsys\.user_catalog\b" \
//		"phase:2,rev:'2.1.3',capture,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase,t:replaceComments,t:compressWhiteSpace,ctl:auditLogParts=+E, \
//		block,msg:'Blind SQL Injection Attack',id:'959517',tag:'WEB_ATTACK/SQL_INJECTION',tag:'WASCTC/WASC-19',tag:'OWASP_TOP_10/A1',tag:'OWASP_AppSensor/CIE1', \
//		tag:'PCI/6.5.2',logdata:'%{TX.0}',severity:'2',setvar:'tx.msg=%{rule.msg}',setvar:tx.sql_injection_score=+%{tx.critical_anomaly_score}, \
//		setvar:tx.anomaly_score=+%{tx.critical_anomaly_score},setvar:tx.%{rule.id}-WEB_ATTACK/SQL_INJECTION-%{matched_var_name}=%{tx.0}"
//
// # When using in a chain, the action will be executed when an individual rule matches instead of the entire chain match.
//
//	SecRule REQUEST_FILENAME "@contains /test.php" "chain,id:7,phase:1,t:none,nolog,setvar:tx.auth_attempt=+1"
//		SecRule ARGS_POST:action "@streq login" "t:none"
//
// # Increment every time that test.php is visited (regardless of the parameters submitted).
// # If the desired goal is to set the variable only if the entire rule matches,
// # it should be included in the last rule of the chain.
//
//	SecRule REQUEST_FILENAME "@streq test.php" "chain,id:7,phase:1,t:none,nolog"
//		SecRule ARGS_POST:action "@streq login" "t:none,setvar:tx.auth_attempt=+1"
//
// ```
type setvarFn struct {
	key   macro.Macro
	value macro.Macro
	// rest is what follows a leading %{self} in the value, so the result can be appended in place.
	rest       macro.Macro
	collection variables.RuleVariable
	isRemove   bool
	// isRelative is decided from the rule text: a sign followed by an integer, a macro or nothing.
	isRelative bool
}

func (a *setvarFn) Init(_ plugintypes.RuleMetadata, data string) error {
	if len(data) == 0 {
		return ErrMissingArguments
	}

	if data[0] == '!' {
		a.isRemove = true
		data = data[1:]
	}

	var err error
	key, val, valOk := strings.Cut(data, "=")
	colKey, colVal, colOk := strings.Cut(key, ".")
	// Right not it only makes sense to allow setting TX
	// key is also required
	if strings.ToUpper(colKey) != "TX" {
		return errors.New("invalid arguments, expected collection TX")
	}
	if strings.TrimSpace(colVal) == "" {
		return errors.New("invalid arguments, expected syntax TX.{key}={value}")
	}
	a.collection, err = variables.Parse(colKey)
	if err != nil {
		return err
	}
	if colOk {
		macro, err := macro.NewMacro(colVal)
		if err != nil {
			return err
		}
		a.key = macro
	}

	if !valOk {
		if a.isRemove {
			// Removing a variable takes no value
			return nil
		}
		// Without a value the variable is set to 1 (usually used for setting flags),
		// as ModSecurity does
		val = "1"
	}
	if val == "" {
		// An empty value sets the variable to the empty string; Evaluate handles a nil macro
		return nil
	}
	m, err := macro.NewMacro(val)
	if err != nil {
		return err
	}
	a.value = m
	a.isRelative = isRelativeChange(val)
	// A value that starts with the variable's own macro is appended to it.
	self := "%{" + key + "}"
	if !a.isRemove && colOk && !strings.Contains(colVal, "%{") && len(val) > len(self) && strings.EqualFold(val[:len(self)], self) {
		if a.rest, err = macro.NewMacro(val[len(self):]); err != nil {
			return err
		}
	}
	return nil
}

// isRelativeChange reports whether the rule text is a sign followed by an integer, a macro or nothing.
func isRelativeChange(val string) bool {
	if val == "" || (val[0] != '+' && val[0] != '-') {
		return false
	}
	operand, _, _ := strings.Cut(val[1:], "%{")
	if operand == "" {
		return true
	}
	_, err := strconv.Atoi(operand)
	return err == nil
}

// saturatingAdd adds without wrapping around the int range.
func saturatingAdd(a, b int) int {
	if b > 0 && a > math.MaxInt-b {
		return math.MaxInt
	}
	if b < 0 && a < math.MinInt-b {
		return math.MinInt
	}
	return a + b
}

func (a *setvarFn) Evaluate(r plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	key := a.key.Expand(tx)
	if key == "" {
		// The key is a macro naming an unset variable
		tx.DebugLogger().Debug().Int("rule_id", r.ID()).Str("var_key", a.key.String()).Msg("setvar key expanded to the empty string, skipping")
		return
	}
	if a.rest != nil && a.appendInPlace(tx, utils.ToLower(key)) {
		return
	}
	value := ""
	if a.value != nil {
		value = a.value.Expand(tx)
	}
	tx.DebugLogger().Debug().
		Str("var_key", key).
		Str("var_value", value).
		Int("rule_id", r.ID()).
		Msg("Action evaluated")
	a.evaluateTxCollection(r, tx, key, value)
}

// appendInPlace handles tx.x=%{tx.x}rest. When the variable already has a value, it
// extends it in place without copying the whole string. When the variable does not
// exist yet, %{self} expands to the empty string, as any unset macro does. It reports false when the general path is
// needed: a current value that would be read as arithmetic (starts with + or -).
func (a *setvarFn) appendInPlace(tx plugintypes.TransactionState, key string) bool {
	col, ok := tx.Collection(a.collection).(collection.Map)
	if !ok || col == nil {
		return false
	}
	cur := col.Get(key)
	if len(cur) == 0 {
		col.Set(key, []string{a.rest.Expand(tx)})
		return true
	}
	if cur[0] == "" || cur[0][0] == '+' || cur[0][0] == '-' {
		return false
	}
	ap, ok := col.(appender)
	if !ok {
		return false
	}
	ap.Append(key, a.rest.Expand(tx))
	return true
}

func (a *setvarFn) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func (a *setvarFn) evaluateTxCollection(r plugintypes.RuleMetadata, tx plugintypes.TransactionState, key string, value string) {
	var col collection.Map
	if c, ok := tx.Collection(a.collection).(collection.Map); !ok {
		tx.DebugLogger().Error().Msg("collection in setvar is not a map")
		return
	} else {
		col = c
	}
	if col == nil {
		tx.DebugLogger().Error().Msg("collection in setvar is nil")
		return
	}

	if a.isRemove {
		col.Remove(key)
		return
	}
	currentVal := ""
	if r := col.Get(key); len(r) > 0 {
		currentVal = r[0]
	}
	var err error
	switch {
	case len(value) == 0:
		// if nothing to input
		col.Set(key, []string{""})
	// The rule text decides whether this is arithmetic; the expanded operand only supplies the number.
	case a.isRelative:
		val := 0
		if len(value) > 1 {
			val, err = strconv.Atoi(value[1:])
			if err != nil && !errors.Is(err, strconv.ErrRange) {
				// An unset macro stays as text: report it and keep the variable.
				if strings.HasPrefix(value[1:], "tx.") {
					tx.DebugLogger().Error().
						Str("var_value", value).
						Int("rule_id", r.ID()).
						Err(err).
						Msg(value)
					return
				}
				// A non-integer operand adds 0 and leaves the variable in place.
				val = 0
				tx.DebugLogger().Debug().
					Str("var_value", value).
					Int("rule_id", r.ID()).
					Err(err).
					Msg("setvar operand is not an integer, using 0")
			}
		}
		currentValInt := 0
		if currentVal != "" {
			currentValInt, err = strconv.Atoi(currentVal)
			if err != nil {
				// A non numeric current value counts as 0, as it does for the numerical
				// operators, so the increment is applied instead of being dropped.
				tx.DebugLogger().Warn().
					Str("var_key", currentVal).
					Int("rule_id", r.ID()).
					Err(err).
					Msg("Current value is not an integer, using 0")
				currentValInt = 0
			}
		}
		if value[0] == '-' {
			// -MinInt overflows back to MinInt: saturate to MaxInt instead.
			if val == math.MinInt {
				val = math.MaxInt
			} else {
				val = -val
			}
		}
		col.Set(key, []string{strconv.Itoa(saturatingAdd(currentValInt, val))})
	default:
		col.Set(key, []string{value})
	}
}

func setvar() plugintypes.Action {
	return &setvarFn{}
}

var (
	_ plugintypes.Action = &setvarFn{}
	_ ruleActionWrapper  = setvar
)
