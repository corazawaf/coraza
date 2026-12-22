// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.rx

package operators

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"rsc.io/binaryregexp"

	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Performs regular expression pattern matching using RE2 syntax. This is the default operator
// if no @ prefix is specified. Supports capturing groups (up to 9, stored in TX:1 to TX:9) for use in rule actions.
// By default enables dotall mode (?s) where . matches newlines for compatibility with ModSecurity.
// ^ and $ match only at the start and end of the value, as in ModSecurity v2; a pattern that
// needs them to match at each line break writes (?m) itself. A build with the
// coraza.rule.regex_multiline tag compiles every pattern in multiline mode instead, which was
// the default before v3.9.0 (see ADR-0076).
//
// The pattern runs on UTF-8 characters, so . and negated classes count a multi-byte
// sequence once. For a pattern that counts characters this way and names no non-ASCII
// character, a value with non-ASCII bytes that does not match is tried once more with every
// byte as one character, so a rule cannot be evaded by padding with multi-byte sequences.
// A negated rule (!@rx) still sees the character match. A byte escape such as [\x00-\xff]
// matches bytes only.
//
// Arguments:
// Regular expression pattern following RE2 syntax. The pattern is automatically wrapped with
// mode flags for proper matching behavior.
//
// Returns:
// true if the pattern matches the input, false otherwise
//
// Example:
// ```seclang
// # Match User-Agent containing "nikto" (with explicit @rx)
// SecRule REQUEST_HEADERS:User-Agent "@rx nikto" "id:180,deny,log"
//
// # Implicit operator usage (same as @rx)
// SecRule ARGS "(?i)union.*select" "id:181,deny"
//
// # Capture groups for reuse in actions
// SecRule REQUEST_URI "@rx ^/api/v(\d+)" "id:182,setvar:tx.api_version=%{TX.1}"
// ```
type rx struct {
	re           *regexp.Regexp
	minLen       int
	prefilter    func(string) bool // returns true if regex might match; nil = no prefilter
	exactMatch   string            // non-empty: pattern is ^literal$; skip NFA entirely
	exactMatchCI bool              // true when exactMatch uses case-insensitive comparison
	bytewise     bool              // true: retry non-ASCII values with each byte as a character
}

// rxCompiled holds all compile-time artifacts for a regex pattern so they can
// be computed once and shared via memoize when the same pattern appears in
// multiple rules.
type rxCompiled struct {
	re           *regexp.Regexp
	minLen       int
	prefilter    func(string) bool
	exactMatch   string
	exactMatchCI bool
	bytewise     bool
}

var _ plugintypes.Operator = (*rx)(nil)

// maxRxMacroCache bounds the expanded patterns kept by a rule with a macro.
const maxRxMacroCache = 64

// rxMacro is an @rx whose pattern holds a macro. The pattern is expanded on each
// evaluation and the compiled result is cached per expanded text.
type rxMacro struct {
	macro   macro.Macro
	options plugintypes.OperatorOptions
	mu      sync.Mutex
	cache   map[string]plugintypes.Operator // nil value: the expanded text does not compile
	// charOnly is set by CharMatchOnly and passed to every expanded pattern.
	charOnly bool
}

var _ plugintypes.Operator = (*rxMacro)(nil)

func (o *rxMacro) Evaluate(tx plugintypes.TransactionState, value string) bool {
	expanded := o.macro.Expand(tx)
	o.mu.Lock()
	op, ok := o.cache[expanded]
	o.mu.Unlock()
	if !ok {
		opts := o.options
		opts.Arguments = expanded
		opts.Memoizer = nil // expanded text can be client controlled, do not keep it forever
		op, _ = newStaticRX(opts)
		if c, ok := op.(*rx); ok && o.charOnly {
			c.CharMatchOnly()
		}
		o.mu.Lock()
		if len(o.cache) >= maxRxMacroCache {
			o.cache = map[string]plugintypes.Operator{}
		}
		o.cache[expanded] = op
		o.mu.Unlock()
	}
	if op == nil {
		return false
	}
	return op.Evaluate(tx, value)
}

func newRX(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	if strings.Contains(options.Arguments, "%{") {
		// A pattern that is not a valid macro (such as a%{2}) stays a plain expression.
		// An invalid expression such as "(%{" compiles as a macro with no variable.
		if m, err := macro.NewMacro(options.Arguments); err == nil && m.(interface{ IsExpandable() bool }).IsExpandable() {
			return &rxMacro{macro: m, options: options, cache: map[string]plugintypes.Operator{}}, nil
		}
	}
	return newStaticRX(options)
}

func newStaticRX(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	options.Arguments = pcreSpaceClasses(options.Arguments)
	options.Arguments = asciiFold(options.Arguments)

	var data string
	if shouldNotUseMultilineRegexesOperatorByDefault {
		// (?s) enables dotall mode, required by some CRS rules and matching ModSec behavior, see
		// - https://github.com/google/re2/wiki/Syntax
		// - Flag usage: https://groups.google.com/g/golang-nuts/c/jiVdamGFU9E
		data = fmt.Sprintf("(?s)%s", options.Arguments)
	} else {
		// coraza.rule.regex_multiline: the pre-v3.9.0 default, where ^ and $ also match at
		// each line break of the value. See ADR-0076 and https://github.com/corazawaf/coraza/pull/876
		data = fmt.Sprintf("(?sm)%s", options.Arguments)
	}

	if matchesArbitraryBytes(data) {
		// Use binary regex matcher if expression matches non-utf8 bytes. The binary matcher does
		// not match unicode, meaning we cannot support expressions with both unicode and non-utf8
		// matches. This should not be commonly needed.
		return newBinaryRX(data, options)
	}

	// Compile regex + prefilter together so memoize caches all artifacts as one
	// unit. This avoids re-parsing the AST for minMatchLength/prefilterFunc when
	// the same pattern appears in multiple rules.
	//
	// The prefilter flag is part of the key because the global cache is shared
	// across all WAF instances: two WAFs with different SecRxPreFilter settings
	// must not share a compiled artifact.
	cacheKey := fmt.Sprintf("rx:%v:%s", options.RxPreFilterEnabled, data)
	compiled, err := memoizeDo(options.Memoizer, cacheKey, func() (any, error) {
		re, err := regexp.Compile(data)
		if err != nil {
			return nil, err
		}
		c := &rxCompiled{re: re, bytewise: countsMultibyte(data)}
		if options.RxPreFilterEnabled {
			c.minLen = minMatchLength(data)
			c.prefilter = prefilterFunc(data)
			// Gap 2: detect pure ^literal$ patterns and bypass the NFA entirely.
			// Parse options.Arguments (the original, un-wrapped pattern) so that
			// ^ is OpBeginText and $ is OpEndText — without the (?m) flag that
			// newRX prepends, which would convert them to OpBeginLine/OpEndLine
			// and make position-0 reasoning unsound.
			if origParsed, err2 := syntax.Parse(options.Arguments, syntax.Perl); err2 == nil {
				if lit, ci := extractExactMatch(origParsed.Simplify()); lit != "" {
					c.exactMatch = lit
					c.exactMatchCI = ci
				}
			}
		}
		return c, nil
	})
	if err != nil {
		return nil, err
	}
	c := compiled.(*rxCompiled)
	return &rx{
		re:           c.re,
		minLen:       c.minLen,
		prefilter:    c.prefilter,
		exactMatch:   c.exactMatch,
		exactMatchCI: c.exactMatchCI,
		bytewise:     c.bytewise,
	}, nil
}

// CharMatchOnly turns off the retry with each byte as a character. A negated rule
// calls it: its result must come from the character match alone, or a value the
// pattern accepts only bytewise would stop the rule from firing.
func (o *rx) CharMatchOnly() { o.bytewise = false }

// CharMatchOnly does the same for every pattern the macro expands to.
func (o *rxMacro) CharMatchOnly() { o.charOnly = true }

func (o *rx) Evaluate(tx plugintypes.TransactionState, value string) bool {
	// Prefiltering evaluation is performed here, skipping regex evaluation for clearly non-matching inputs.
	if len(value) < o.minLen {
		return false
	}
	if o.prefilter != nil && !o.prefilter(value) {
		return false
	}
	// Gap 2: exact-match bypass for patterns like ^Upload$ — skip the NFA entirely.
	// The \n guard protects against multi-line inputs where (?m)$ matches
	// before a newline (e.g. "Upload\nmore" would satisfy (?sm)^Upload$).
	if o.exactMatch != "" && !strings.ContainsRune(value, '\n') {
		var ok bool
		if o.exactMatchCI {
			ok = strings.EqualFold(value, o.exactMatch)
		} else {
			ok = value == o.exactMatch
		}
		// The whole input is the match: store it as the regex path would.
		if ok && tx.Capturing() {
			tx.CaptureField(0, value)
		}
		return ok
	}

	if o.match(tx, value, false) {
		return true
	}
	if o.bytewise && !isASCII(value) {
		return o.match(tx, bytesAsRunes(value), true)
	}
	return false
}

// match runs the expression on value. When asRunes is set, value came from
// bytesAsRunes and captures are turned back into the original bytes.
func (o *rx) match(tx plugintypes.TransactionState, value string, asRunes bool) bool {
	if tx.Capturing() {
		// FindStringSubmatchIndex returns a slice of index pairs [start0, end0, start1, end1, ...]
		// instead of allocating new strings for each capture group. We then slice the original
		// input value[start:end] to get zero-allocation substrings.
		match := o.re.FindStringSubmatchIndex(value)
		if match == nil {
			return false
		}
		// match has 2 entries per group: match[2*i] is the start index,
		// match[2*i+1] is the end index for capture group i. Group 0 is
		// the full match, groups 1..N are the parenthesized sub-expressions.
		for i := 0; i < len(match)/2; i++ {
			if i == 10 {
				return true
			}
			// A negative start index means the group did not participate in the match
			// (e.g. an optional group like (foo)? when foo is absent).
			if match[2*i] >= 0 {
				field := value[match[2*i]:match[2*i+1]]
				if asRunes {
					field = runesAsBytes(field)
				}
				tx.CaptureField(i, field)
			} else {
				tx.CaptureField(i, "")
			}
		}
		return true
	} else {
		return o.re.MatchString(value)
	}
}

// binaryRx is exactly the same as rx, but using the binaryregexp package for matching
// arbitrary bytes.
type binaryRX struct {
	re *binaryregexp.Regexp
}

var _ plugintypes.Operator = (*binaryRX)(nil)

func newBinaryRX(data string, options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	re, err := memoizeDo(options.Memoizer, memoizeKey("binaryrx", data), func() (any, error) { return binaryregexp.Compile(data) })
	if err != nil {
		return nil, err
	}
	return &binaryRX{re: re.(*binaryregexp.Regexp)}, nil
}

func (o *binaryRX) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if tx.Capturing() {
		match := o.re.FindStringSubmatch(value)
		if len(match) == 0 {
			return false
		}
		for i, c := range match {
			if i == 10 {
				return true
			}
			tx.CaptureField(i, c)
		}
		return true
	} else {
		return o.re.MatchString(value)
	}
}

func init() {
	Register("rx", newRX)
}

// matchesArbitraryBytes checks for control sequences for byte matches in the expression.
// It returns true if a hex or octal escape names a byte >= 0x80, or if the decoded
// expression is not valid utf8.
func matchesArbitraryBytes(expr string) bool {
	decoded := make([]byte, 0, len(expr))
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c != '\\' {
			decoded = append(decoded, c)
			continue
		}
		if i+3 >= len(expr) {
			decoded = append(decoded, expr[i:]...)
			break
		}
		// \Q...\E is literal text.
		if expr[i+1] == 'Q' {
			end := len(expr)
			if n := strings.Index(expr[i:], `\E`); n != -1 {
				end = i + n + 2
			}
			decoded = append(decoded, expr[i:end]...)
			i = end - 1
			continue
		}
		// Byte escapes are spelled \xNN, \x{NN} or octal \ooo. Any other escape is
		// taken whole, so the second backslash of \\ does not start one.
		if expr[i+1] != 'x' && (expr[i+1] < '0' || expr[i+1] > '7') {
			decoded = append(decoded, expr[i], expr[i+1])
			i++
			continue
		}

		// Handle braced hex escapes like \x{bc} by converting to the
		// unbraced form \xbc so strconv.UnquoteChar can parse them.
		sub := expr[i:]
		advance := 3 // default for \xNN and \ooo (4 chars total, skip 3 extra)
		if expr[i+1] == 'x' && len(sub) >= 6 && sub[2] == '{' {
			if end := strings.IndexByte(sub, '}'); end != -1 {
				if end-3 > 2 {
					// More than two digits is a code point, not a byte.
					decoded = append(decoded, 'x')
					i += end
					continue
				}
				sub = `\x` + sub[3:end]
				advance = end
			}
		}

		v, mb, _, err := strconv.UnquoteChar(sub, 0)
		if err != nil || mb {
			// Wasn't a byte escape sequence, shouldn't happen in practice.
			decoded = append(decoded, expr[i])
			continue
		}

		if v >= 0x80 {
			return true
		}
		decoded = append(decoded, byte(v))
		i += advance
	}

	return !utf8.Valid(decoded)
}
