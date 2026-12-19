// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.validateNid

package operators

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
)

type validateNidFunction = func(input string) bool

// Description:
// Validates that the input contains a valid National Identifier for the specified country.
// Uses country-specific validation algorithms (Luhn check, format rules, etc.).
// Supports multiple country codes with custom regex patterns.
//
// Arguments:
// Country code and regex pattern separated by space (e.g., "cl ^[0-9]{7,8}-[0-9Kk]$" for Chile RUT).
// Currently supports: "cl" (Chile RUT), "us" (US SSN).
//
// The "us" check accepts area numbers 001-665 and 667-899, the areas the SSA
// assigns since its 2011 randomization. ModSecurity's @verifySSN still rejects
// areas 740 and above. It also rejects a zero group or serial and numbers made
// of one repeated digit or an ascending run.
//
// Returns:
// true if the national ID is valid, false otherwise
//
// Example:
// ```seclang
// # Validate Chilean RUT format
// SecRule ARGS:rut "@validateNid cl ^[0-9]{7,8}-[0-9Kk]$" "id:195,pass,log"
//
// # Reject invalid Chilean national IDs
// SecRule ARGS:nid "!@validateNid cl ^[0-9]{7,8}-[0-9Kk]$" "id:196,deny,msg:'Invalid RUT'"
// ```
type validateNid struct {
	fn validateNidFunction
	re *regexp.Regexp
}

var _ plugintypes.Operator = (*validateNid)(nil)

func newValidateNID(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	typ, expr, ok := strings.Cut(data, " ")
	if !ok {
		return nil, fmt.Errorf("invalid @validateNid argument")
	}
	var fn validateNidFunction
	switch typ {
	case "cl":
		fn = nidCl
	case "us":
		fn = nidUs
	default:
		return nil, fmt.Errorf("invalid @validateNid argument")
	}

	expr = utils.PCRESpaceClasses(expr)
	re, err := memoizeDo(options.Memoizer, "regexp:"+expr, func() (any, error) { return regexp.Compile(expr) })
	if err != nil {
		return nil, err
	}

	return &validateNid{fn: fn, re: re.(*regexp.Regexp)}, nil
}

func (o *validateNid) Evaluate(tx plugintypes.TransactionState, value string) bool {
	// Every candidate is checked: invalid ones must not hide a valid one that follows.
	// Only the first valid number is captured, as TX.0; TX.1-9 belong to @rx groups.
	for _, m := range o.re.FindAllString(value, -1) {
		if o.fn(m) {
			tx.CaptureField(0, m)
			return true
		}
	}
	return false
}

var nonDigitOrK = regexp.MustCompile(`[^\dk]`)

func nidCl(nid string) bool {
	if len(nid) < 8 {
		return false
	}
	nid = strings.ToLower(nid)
	nid = nonDigitOrK.ReplaceAllString(nid, "")
	if nid == "" {
		return false
	}
	rut, _ := strconv.Atoi(nid[:len(nid)-1])
	dv := nid[len(nid)-1:]

	var sum = 0
	var factor = 2
	var ndv string
	for ; rut != 0; rut /= 10 {
		sum += rut % 10 * factor
		if factor == 7 {
			factor = 2
		} else {
			factor++
		}
	}

	val := sum % 11
	switch val {
	case 0:
		ndv = "0"
	case 1:
		ndv = "k"
	default:
		ndv = strconv.Itoa(11 - val)
	}
	return ndv == dv
}

var nonDigit = regexp.MustCompile(`[^\d]`)

func nidUs(nid string) bool {
	nid = nonDigit.ReplaceAllString(nid, "")
	if len(nid) < 9 {
		return false
	}
	area, _ := strconv.Atoi(nid[0:3])
	group, _ := strconv.Atoi(nid[3:5])
	serial, _ := strconv.Atoi(nid[5:9])
	// Since the SSA randomized assignment on 25 June 2011, only areas 000, 666
	// and 900-999 are never assigned (https://www.ssa.gov/employer/randomization.html).
	// ModSecurity's @verifySSN still rejects areas 740 and above.
	if area == 0 || group == 0 || serial == 0 || area >= 900 || area == 666 {
		return false
	}

	sequence := true
	equals := true
	prev := digitToInt(nid[0])
	for i := 1; i < len(nid); i++ {
		curr := digitToInt(nid[i])
		if prev != curr {
			equals = false
		}
		if curr != prev+1 {
			sequence = false
		}
		prev = curr
	}

	return !sequence && !equals
}

func digitToInt(d byte) int {
	return int(d - '0')
}

var (
	_ plugintypes.Operator = &validateNid{}
	_ validateNidFunction  = nidCl
	_ validateNidFunction  = nidUs
)

func init() {
	Register("validateNid", newValidateNID)
}
