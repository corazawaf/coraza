// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.restpath

package operators

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// pathArgumentAdder is implemented by the transaction; its method applies SecArgumentsLimit.
type pathArgumentAdder interface {
	AddPathRequestArgument(key string, value string)
}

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
// true if the URI starts with the path template (after an optional scheme://host), false otherwise. Matched placeholders are available in ARGS_PATH.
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
	args := options.Arguments
	if strings.Contains(args, "%") {
		args = canonicalPath(args)
	}
	// Text outside the placeholders is literal, so it is quoted; placeholders become named groups.
	var sb strings.Builder
	last := 0
	for _, loc := range rePathTokenRe.FindAllStringSubmatchIndex(args, -1) {
		sb.WriteString(regexp.QuoteMeta(args[last:loc[0]]))
		fmt.Fprintf(&sb, "(?P<%s>%s+)", args[loc[2]:loc[3]], class)
		last = loc[1]
	}
	sb.WriteString(regexp.QuoteMeta(args[last:]))
	data := sb.String()

	// The template starts at the first character of the value, optionally after scheme://host
	// (absolute-form request line). The end stays open.
	data = "^(?:[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*)?(?:" + data + ")"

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
	return o.evaluate(tx, o.re, canonicalPath(value), true)
}

// EvaluateVariable is used by the rule engine, which knows the variable the value came from.
func (o *restpath) EvaluateVariable(tx plugintypes.TransactionState, variable variables.RuleVariable, value string) bool {
	if variable == variables.RequestFilename {
		// REQUEST_FILENAME holds the decoded path, where an encoded '/' would end a placeholder
		// that a router keeps whole. When the value is that path untransformed, the segments
		// are taken from the raw path instead, which still has the '/' encoded.
		if raw, _, _ := strings.Cut(tx.Variables().RequestURI().Get(), "?"); strings.Contains(raw, "%") {
			if c := canonicalPath(raw); restoreSeparators(c) == value {
				return o.evaluate(tx, o.re, c, true)
			}
		}
		// Not decoded again: the value is decoded already.
		return o.evaluate(tx, o.pathRe, value, false)
	}
	return o.evaluate(tx, o.re, canonicalPath(value), true)
}

// evaluate matches value with re and stores the named groups in ARGS_PATH. canonical says
// value came from canonicalPath, so the separators it kept encoded are decoded in the groups.
func (o *restpath) evaluate(tx plugintypes.TransactionState, re *regexp.Regexp, value string, canonical bool) bool {
	match := re.FindStringSubmatch(value)
	if len(match) == 0 {
		return false
	}
	argsPath := tx.Variables().ArgsPath()
	for i, m := range re.SubexpNames() {
		if i == 0 || m == "" {
			continue
		}
		v := match[i]
		if canonical {
			v = restoreSeparators(v)
		}
		// Add, not SetIndex: a second match (another rule, a query string, a repeated header)
		// must not replace a value an earlier match stored. A value already stored is not repeated.
		// The check reads at most SecArgumentsLimit values: the adder stores no more than that.
		if slices.Contains(argsPath.Get(m), v) {
			continue
		}
		if adder, ok := tx.(pathArgumentAdder); ok {
			adder.AddPathRequestArgument(m, v)
		} else {
			argsPath.Add(m, v)
		}
	}
	return true
}

// canonicalPath decodes the escapes of the path part (before any '?') the way a router does,
// except %2F, %3F and %25, which would change how the path splits. A '%' that starts no escape becomes %25.
func canonicalPath(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	path, query, hasQuery := strings.Cut(s, "?")
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c != '%' {
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(path) {
			b.WriteString("%25")
			continue
		}
		hi, ok1 := unhexByte(path[i+1])
		lo, ok2 := unhexByte(path[i+2])
		if !ok1 || !ok2 {
			b.WriteString("%25")
			continue
		}
		d := hi<<4 | lo
		switch d {
		case '/', '?', '%':
			b.WriteString("%" + strings.ToUpper(path[i+1:i+3]))
		default:
			b.WriteByte(d)
		}
		i += 2
	}
	if hasQuery {
		b.WriteByte('?')
		b.WriteString(query)
	}
	return b.String()
}

func unhexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// restoreSeparators decodes the three escapes canonicalPath kept.
func restoreSeparators(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	return strings.NewReplacer("%2F", "/", "%3F", "?", "%25", "%").Replace(s)
}

func init() {
	Register("restpath", newRESTPath)
}
