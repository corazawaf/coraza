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
	urlutil "github.com/corazawaf/coraza/v3/internal/url"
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
// true if the value starts with the path template, false otherwise. REQUEST_URI and REQUEST_FILENAME
// hold the target without its scheme and host already; REQUEST_URI_RAW is cut the same way before
// it is matched; any other value may start with scheme://host. Matched placeholders are available
// in ARGS_PATH.
//
// On REQUEST_URI and REQUEST_FILENAME, which are percent-decoded, an encoded '/' or '?' stays
// inside a placeholder as a router keeps it, but only when the rule applies no transformation
// that changes the value, or only t:lowercase. With another such transformation (for example
// t:normalizePath) the decoded value is matched and an encoded '/' or '?' ends the placeholder.
// Apply @restpath to REQUEST_URI_RAW instead when the rule needs those transformations.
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
	// re matches any value, optionally after scheme://host.
	re *regexp.Regexp
	// targetRe matches a target already in origin form (REQUEST_URI, REQUEST_URI_RAW once
	// cut): no scheme is skipped, so "evil:/admin" left over from "x:evil:/admin" does not
	// match "/admin".
	targetRe *regexp.Regexp
	// pathRe is targetRe for REQUEST_FILENAME: a "?" there is part of the path.
	pathRe *regexp.Regexp
}

var _ plugintypes.Operator = (*restpath)(nil)

func compileRESTPath(options plugintypes.OperatorOptions, class string, schemeAndHost bool) (*regexp.Regexp, error) {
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

	// The template starts at the first character of the value. The end stays open.
	if schemeAndHost {
		// Optionally after scheme://host, as in an absolute-form request line.
		data = "^(?:[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*)?(?:" + data + ")"
	} else {
		data = "^(?:" + data + ")"
	}

	re, err := memoizeDo(options.Memoizer, "regexp:"+data, func() (any, error) { return regexp.Compile(data) })
	if err != nil {
		return nil, err
	}
	return re.(*regexp.Regexp), nil
}

func newRESTPath(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	re, err := compileRESTPath(options, "[^?/]", true)
	if err != nil {
		return nil, err
	}
	targetRe, err := compileRESTPath(options, "[^?/]", false)
	if err != nil {
		return nil, err
	}
	pathRe, err := compileRESTPath(options, "[^/]", false)
	if err != nil {
		return nil, err
	}
	return &restpath{re: re, targetRe: targetRe, pathRe: pathRe}, nil
}

func (o *restpath) Evaluate(tx plugintypes.TransactionState, value string) bool {
	return o.evaluate(tx, o.re, canonicalPath(value), true)
}

// EvaluateVariable is used by the rule engine, which knows the variable the value came from.
func (o *restpath) EvaluateVariable(tx plugintypes.TransactionState, variable variables.RuleVariable, value string) bool {
	switch variable {
	case variables.RequestURIRaw:
		// The target as sent: cut it the way ProcessURI cuts REQUEST_URI.
		return o.evaluate(tx, o.targetRe, canonicalPath(urlutil.OriginFormTarget(value)), true)
	case variables.RequestURI, variables.RequestFilename:
		// REQUEST_URI and REQUEST_FILENAME hold the decoded target, where an encoded '/' or
		// '?' would end a placeholder that a router keeps whole. When the value is that
		// target untransformed, the segments are taken from the target as sent instead
		// (REQUEST_URI_RAW, cut the way ProcessURI cuts it), which still has them encoded.
		raw, _ := urlutil.StripRawFragment(tx.Variables().RequestURIRaw().Get())
		authorityForm := false
		if tx.Variables().RequestMethod().Get() == "CONNECT" {
			raw, authorityForm = urlutil.ConnectTarget(raw)
		}
		if !authorityForm {
			raw = urlutil.OriginFormTarget(raw)
		}
		if variable == variables.RequestFilename {
			raw, _, _ = strings.Cut(raw, "?")
		}
		switch decoded := urlutil.PercentDecode(raw); value {
		case decoded:
			return o.evaluate(tx, o.targetRe, canonicalPath(raw), true)
		case lowerASCII(decoded, false):
			// t:lowercase, the usual transformation: the target is lowercased the same way.
			return o.evaluate(tx, o.targetRe, lowerASCII(canonicalPath(raw), true), true)
		}
		// Not decoded again: the value is decoded already.
		if variable == variables.RequestFilename {
			return o.evaluate(tx, o.pathRe, value, false)
		}
		return o.evaluate(tx, o.targetRe, value, false)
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

// lowerASCII lowercases ASCII letters as t:lowercase does. With keepEscapes, the two characters
// after a '%' are kept, so the escapes canonicalPath kept still read as escapes.
func lowerASCII(s string, keepEscapes bool) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '%' && keepEscapes:
			i += 2
		case 'A' <= c && c <= 'Z':
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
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
