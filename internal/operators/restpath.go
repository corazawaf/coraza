// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.restpath

package operators

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types/variables"
)

var rePathTokenRe = regexp.MustCompile(`\{([^\}]+)\}`)

// Description:
// Takes a path expression with placeholders and transforms it to a regex for REST endpoint validation.
// Extracts path parameters from the URI and stores them in ARGS_PATH collection for use in rules.
// Useful for validating REST API endpoints with dynamic path segments.
//
// Arguments:
// Path template with {placeholder} syntax (e.g., "/api/v1/users/{id}/posts/{postId}").
// Placeholders are converted to named capture groups and stored as ARGS_PATH variables.
//
// Returns:
// true if the URI matches the path template, false otherwise. Matched placeholders are available in ARGS_PATH.
//
// Example:
// ```seclang
// # Match REST endpoint and extract path parameters
// SecRule REQUEST_URI "@restpath /api/v1/users/{userId}/posts/{postId}" "id:201,pass,log"
//
// # Validate extracted path parameter
// SecRule ARGS_PATH:userId "@rx ^[0-9]+$" "id:202,deny,msg:'Invalid user ID format'"
// ```
//
// A placeholder ends at "?" in REQUEST_URI, where it starts the query string, but not in
// REQUEST_FILENAME, which holds the decoded path only.
type restpath struct {
	re *regexp.Regexp
	// pathRe is used for REQUEST_FILENAME: a "?" there is part of the path.
	pathRe *regexp.Regexp
}

var _ plugintypes.Operator = (*restpath)(nil)

func compileRESTPath(options plugintypes.OperatorOptions, class string) (*regexp.Regexp, error) {
	// Text outside the placeholders is literal, so it is quoted; placeholders become named groups.
	var sb strings.Builder
	last := 0
	for _, loc := range rePathTokenRe.FindAllStringSubmatchIndex(options.Arguments, -1) {
		sb.WriteString(regexp.QuoteMeta(options.Arguments[last:loc[0]]))
		fmt.Fprintf(&sb, "(?P<%s>%s+)", options.Arguments[loc[2]:loc[3]], class)
		last = loc[1]
	}
	sb.WriteString(regexp.QuoteMeta(options.Arguments[last:]))
	data := sb.String()

	re, err := memoizeDo(options.Memoizer, "regexp:"+data, func() (any, error) { return regexp.Compile(data) })
	if err != nil {
		return nil, err
	}
	return re.(*regexp.Regexp), nil
}

func newRESTPath(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	re, err := compileRESTPath(options, "[^?/]")
	if err != nil {
		return nil, err
	}
	pathRe, err := compileRESTPath(options, "[^/]")
	if err != nil {
		return nil, err
	}
	return &restpath{re: re, pathRe: pathRe}, nil
}

func (o *restpath) Evaluate(tx plugintypes.TransactionState, value string) bool {
	return o.evaluate(tx, o.re, value)
}

// EvaluateVariable is used by the rule engine, which knows the variable the value came from.
func (o *restpath) EvaluateVariable(tx plugintypes.TransactionState, variable variables.RuleVariable, value string) bool {
	if variable == variables.RequestFilename {
		return o.evaluate(tx, o.pathRe, value)
	}
	return o.evaluate(tx, o.re, value)
}

func (o *restpath) evaluate(tx plugintypes.TransactionState, re *regexp.Regexp, value string) bool {
	// we use the re regex to match the path and match named captured groups
	// to the ARGS_PATH
	match := re.FindStringSubmatch(value)
	if len(match) == 0 {
		return false
	}
	for i, m := range re.SubexpNames() {
		if i != 0 && m != "" {
			tx.Variables().ArgsPath().SetIndex(m, 0, match[i])
		}
	}
	return true
}

func init() {
	Register("restpath", newRESTPath)
}
