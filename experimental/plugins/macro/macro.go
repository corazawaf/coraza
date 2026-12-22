// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package macro

import (
	"errors"
	"fmt"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

type Macro interface {
	Expand(tx plugintypes.TransactionState) string
	String() string
}

var errEmptyData = errors.New("empty data")

func NewMacro(data string) (Macro, error) {
	if len(data) == 0 {
		return nil, errEmptyData
	}

	macro := &macro{
		tokens: []macroToken{},
	}
	if err := macro.compile(data); err != nil {
		return nil, err
	}
	return macro, nil
}

type macroToken struct {
	text     string
	variable variables.RuleVariable
	key      string
}

// macro is used to create tokenized strings that can be
// "expanded" at high speed and concurrent-safe.
// A macro contains tokens for strings and expansions
// For example: some string %{tx.var} some string
// The previous example would create 3 tokens:
// - String token: some string
// - Variable token: Variable: TX, key: var
// - String token: some string
type macro struct {
	original string
	tokens   []macroToken
}

// Expand the pre-compiled macro expression into a string
func (m *macro) Expand(tx plugintypes.TransactionState) string {
	if len(m.tokens) == 1 {
		return expandToken(tx, m.tokens[0])
	}
	res := strings.Builder{}
	for _, token := range m.tokens {
		res.WriteString(expandToken(tx, token))
	}
	return res.String()
}

// firstGetter is implemented by collections that can return one value without copying all of them.
type firstGetter interface {
	GetFirst(key string) (string, bool)
}

func expandToken(tx plugintypes.TransactionState, token macroToken) string {
	if v, ok := lookupToken(tx, token); ok {
		return v
	}

	// An unset variable expands to the empty string, as in ModSecurity v2 and v3
	tx.DebugLogger().Debug().Str("variable", token.variable.Name()).Str("key", token.key).Msg("key not found in collection, expanding to the empty string")
	return ""
}

// lookupToken returns the value of a token, and false if its key is not found.
func lookupToken(tx plugintypes.TransactionState, token macroToken) (string, bool) {
	if token.variable == variables.Unknown {
		return token.text, true
	}
	switch col := tx.Collection(token.variable).(type) {
	case firstGetter:
		if v, ok := col.GetFirst(token.key); ok {
			return v, true
		}
		// No key given and no first value: fall back to the first member, if any.
		if token.key == "" {
			return firstMember(col)
		}
	case collection.Keyed:
		if c := col.Get(token.key); len(c) > 0 {
			return c[0], true
		}
		// No key given: use the first member of the collection.
		if token.key == "" {
			return firstMember(col)
		}
	case collection.Single:
		return col.Get(), true
	case nil:
		// The transaction has no collection for this variable (e.g. JSON)
	default:
		if c := col.FindAll(); len(c) > 0 {
			return c[0].Value(), true
		}
	}
	return "", false
}

// firstMember returns the first value of col. It avoids FindAll, which copies
// every member, when the collection can give its first value directly.
func firstMember(col any) (string, bool) {
	switch c := col.(type) {
	case interface{ First() (string, bool) }:
		return c.First()
	case interface{ FindAll() []types.MatchData }:
		if all := c.FindAll(); len(all) > 0 {
			return all[0].Value(), true
		}
	}
	return "", false
}

// ExpandedLen returns len(m.Expand(tx)) without building the string.
func (m *macro) ExpandedLen(tx plugintypes.TransactionState) int {
	n := 0
	for _, token := range m.tokens {
		// An unset variable expands to the empty string and adds nothing.
		if v, ok := lookupToken(tx, token); ok {
			n += len(v)
		}
	}
	return n
}

// ExpandBounded returns the first limit bytes of m.Expand(tx) without building
// the rest. A cut result is a copy, so it does not keep a long value alive.
func (m *macro) ExpandBounded(tx plugintypes.TransactionState, limit int) string {
	if len(m.tokens) == 1 {
		v := expandToken(tx, m.tokens[0])
		if len(v) > limit {
			return strings.Clone(v[:limit])
		}
		return v
	}
	res := strings.Builder{}
	for _, token := range m.tokens {
		v := expandToken(tx, token)
		if room := limit - res.Len(); len(v) >= room {
			res.WriteString(v[:room])
			break
		}
		res.WriteString(v)
	}
	return res.String()
}

// compile is used to parse the input and generate the corresponding token
// Example input: %{var.foo} and %{var.bar}
// expected result:
// [0] macroToken{text: "%{var.foo}", variable: &variables.Var, key: "foo"},
// [1] macroToken{text: " and ", variable: nil, key: ""}
// [2] macroToken{text: "%{var.bar}", variable: &variables.Var, key: "bar"}
func (m *macro) compile(input string) error {
	l := len(input)
	if l == 0 {
		return fmt.Errorf("empty macro")
	}

	m.original = input
	var currentToken strings.Builder
	isMacro := false

	for i := 0; i < l; i++ {
		c := input[i]

		// A macro starts at "%{" followed by more input; a trailing "%{" is text.
		if !isMacro && c == '%' && i+2 < l && input[i+1] == '{' {
			if currentToken.Len() > 0 {
				m.tokens = append(m.tokens, macroToken{
					text:     currentToken.String(),
					variable: variables.Unknown,
					key:      "",
				})
				currentToken.Reset()
			}
			isMacro = true
			i++ // Skip '{'
			continue
		}

		if isMacro {
			if c == '}' {
				isMacro = false
				if input[i-1] == '.' {
					return fmt.Errorf("empty variable name")
				}
				// The key keeps its case; each collection folds it or not.
				varName, key, _ := strings.Cut(currentToken.String(), ".")
				v, err := variables.Parse(varName)
				if err != nil {
					return fmt.Errorf("unknown variable %q", varName)
				}
				m.tokens = append(m.tokens, macroToken{
					text:     currentToken.String(),
					variable: v,
					key:      key,
				})
				currentToken.Reset()
				continue
			}

			if !isValidMacroChar(c) {
				return fmt.Errorf("malformed variable starting with %q", "%{"+currentToken.String())
			}

			currentToken.WriteByte(c)

			if i+1 == l {
				return errors.New("malformed variable: no closing braces")
			}
			continue
		}

		currentToken.WriteByte(c)
	}

	if currentToken.Len() > 0 {
		m.tokens = append(m.tokens, macroToken{
			text:     currentToken.String(),
			variable: variables.Unknown,
			key:      "",
		})
	}
	return nil
}

func isValidMacroChar(c byte) bool {
	return c == '[' || c == ']' || c == '.' || c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// String returns the original string
func (m *macro) String() string {
	return m.original
}

// IsExpandable returns true if the macro has at least one variable token.
func (m *macro) IsExpandable() bool {
	for _, t := range m.tokens {
		if t.variable != variables.Unknown {
			return true
		}
	}
	return false
}
