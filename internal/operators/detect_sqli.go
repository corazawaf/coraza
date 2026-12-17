// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.detectSQLi

package operators

import (
	"sort"
	"strings"

	"github.com/corazawaf/libinjection-go"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Detects SQL injection attacks using libinjection library. Returns true if SQL injection
// payload is found in the input. Captures the SQLi fingerprint in field 0 for logging and analysis.
//
// Arguments:
// None. Operates on the target variable specified in the rule.
//
// Returns:
// true if SQL injection is detected, false otherwise
//
// Example:
// ```seclang
// # Detect SQLi in query string
// SecRule ARGS "@detectSQLi" "id:185,deny,log,msg:'SQL Injection Detected'"
//
// # Check request body for SQLi
// SecRule REQUEST_BODY "@detectSQLi" "id:186,deny"
// ```
type detectSQLi struct{}

var _ plugintypes.Operator = (*detectSQLi)(nil)

func newDetectSQLi(plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	return &detectSQLi{}, nil
}

// libinjection-go rescans the rest of a bare word after every keyword in it that ends in a dot
// or backquote (DIV.DIV.DIV.), so its time grows with the length of the word times the number
// of those delimiters in it. The whole value is always inspected. A value whose words cost
// sqliMaxValueCost in all is inspected as written. Past that, words where that product passes
// sqliMaxWordCost are cut to their first sqliKeptWord bytes, costliest first, until the value
// fits sqliMaxValueCost, which bounds the work at sqliMaxValueCost plus sqliKeptWord steps
// per byte of the value.
const (
	sqliMaxValueCost = 1 << 20
	sqliMaxWordCost  = 4096
	sqliKeptWord     = 64
)

// sqliWordEnd marks the bytes that end a bare word in libinjection-go.
var sqliWordEnd = func() (t [256]bool) {
	for _, c := range []byte(" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\v\f\r\"\240\000") {
		t[c] = true
	}
	return
}()

func (o *detectSQLi) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if res, fingerprint := libinjection.IsSQLi(cutCostlyWords(value)); res {
		tx.CaptureField(0, fingerprint)
		return true
	}
	return false
}

// cutCostlyWords returns value with every bare word whose rescanning cost passes
// sqliMaxWordCost cut to sqliKeptWord bytes, once the value's words cost more than
// sqliMaxValueCost in all. Most values are returned unchanged.
func cutCostlyWords(value string) string {
	type word struct{ start, end, cost, keptCost int }
	var costly []word // words past sqliMaxWordCost
	total := 0
	for i := 0; i < len(value); {
		if sqliWordEnd[value[i]] {
			i++
			continue
		}
		start, delims, keptDelims := i, 0, 0
		for ; i < len(value) && !sqliWordEnd[value[i]]; i++ {
			if value[i] == '.' || value[i] == '`' {
				delims++
				if i-start < sqliKeptWord {
					keptDelims++
				}
			}
		}
		cost := delims * (i - start)
		total += cost
		if cost > sqliMaxWordCost {
			costly = append(costly, word{start, i, cost, keptDelims * sqliKeptWord})
		}
	}
	if total <= sqliMaxValueCost {
		return value
	}
	// Cut the costliest words first and stop once the value fits, so a costly
	// filler word does not take a cheaper word with it.
	order := make([]int, len(costly))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(x, y int) bool { return costly[order[x]].cost > costly[order[y]].cost })
	cut := make([]bool, len(costly))
	for _, k := range order {
		if total <= sqliMaxValueCost {
			break
		}
		cut[k] = true
		total -= costly[k].cost - costly[k].keptCost
	}
	var b []byte
	last := 0 // value[last:start] is not copied to b yet
	for k, w := range costly {
		if !cut[k] {
			continue
		}
		kept := value[w.start : w.start+sqliKeptWord]
		b = append(b, value[last:w.start+sqliKeptWord]...)
		// An odd number of backquotes leaves libinjection inside a quoted identifier
		// after the word; the cut word must end in the same state.
		if strings.Count(kept, "`")%2 != strings.Count(value[w.start:w.end], "`")%2 {
			b = append(b, '`')
		}
		last = w.end
	}
	return string(append(b, value[last:]...))
}

func init() {
	Register("detectSQLi", newDetectSQLi)
}
