// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	actionsmod "github.com/corazawaf/coraza/v3/internal/actions"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/operators"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// defaultActions is the built-in action list of every phase without a SecDefaultAction.
var defaultActions = "log,auditlog,pass"

// hasSkipActions reports whether any parsed action is skip or skipAfter.
func hasSkipActions(actions []ruleAction) bool {
	for _, a := range actions {
		if k := strings.ToLower(a.Key); k == "skip" || k == "skipafter" {
			return true
		}
	}
	return false
}

type ruleAction struct {
	Key   string
	Value string
	Atype plugintypes.ActionType
	F     plugintypes.Action
}

// RuleParser is used to programatically create new rules using seclang formatted strings
type RuleParser struct {
	rule           *corazawaf.Rule
	defaultActions map[types.RulePhase][]ruleAction
	options        RuleOptions
}

// ParseVariables parses variables from a string and transforms it into
// variables, variable negations and variable counters.
// Multiple separated variables: VARIABLE1|VARIABLE2|VARIABLE3 (a comma works like a pipe,
// except inside a /regex/ key)
// Variable count: &VARIABLE1
// Variable key negation: REQUEST_HEADERS|!REQUEST_HEADERS:user-agent
func (rp *RuleParser) ParseVariables(vars string) error {

	// 0 = variable name
	// 1 = key
	// 2 = inside regex
	// 3 = inside xpath
	curr := 0
	isNegation := false
	isCount := false
	var curVar []byte
	var curKey []byte
	isEscaped := false
	isquoted := false
	// closedPlainQuote: the closing quote of a quoted plain key was seen
	closedPlainQuote := false
	// An unquoted key that starts with a slash is a regex only if a slash after it can close one.
	lastSlash := lastRegexClose(vars)
	// literalSlash: the key starts with a slash that opens no regex
	literalSlash := false
	for i := 0; i < len(vars); i++ {
		c := vars[i]
		isSeparator := c == '|' || c == ','
		if (isSeparator && curr != 2) || i+1 >= len(vars) || (curr == 2 && c == '/' && !isEscaped) {
			// if next variable or end
			// if regex we ignore |
			// we wont support pipe for xpath, maybe later
			// quotedKey: the key holds a quote; it is read as before
			quotedKey := isquoted
			if isquoted && curr == 1 && c == '\'' {
				// closing quote of a quoted plain key at the end of the string
				closedPlainQuote = true
			} else if !isSeparator {
				// we don't want to miss the last character
				switch {
				case curr == 0:
					curVar = append(curVar, c)
				case curr == 1 && !isquoted && !startsXPath(curVar, curKey):
					// a plain key keeps its last character, a trailing slash too (#1880)
					curKey = append(curKey, c)
				case curr != 2 && c != '/':
					// we don't want the last slash if it's a regex
					curKey = append(curKey, c)
				}
			}
			v, err := variables.Parse(string(curVar))
			if err != nil {
				return err
			}
			if curr == 1 && !v.CanBeSelected() {
				return fmt.Errorf("attempting to select a value inside a non-selectable collection: %s", string(curVar))
			}
			// fmt.Printf("(PREVIOUS %s) %s:%s (%t %t)\n", vars, curvar, curkey, iscount, isnegation)
			switch {
			case isquoted && closedPlainQuote:
				// quoted plain key, the closing quote is not part of the key
				isquoted = false
				closedPlainQuote = false
			case isquoted:
				// if it is quoted we remove the last quote
				if len(vars) <= i+1 || vars[i+1] != '\'' {
					if vars[i] != '\'' {
						// TODO fix here
						return fmt.Errorf("unclosed quote: %q", string(curKey))
					}
				}
				// we skip one additional character
				i += 2
				isquoted = false
			case curr == 2:
				i++
			}

			key := string(curKey)
			// The XML collection holds only /* and //@*; other XPath keys would never match.
			if curr == 3 && !isNegation && v == variables.XML && strings.HasPrefix(key, "/") &&
				key != "/*" && key != "//@*" {
				if isRegex, _ := utils.HasRegex(key); !isRegex {
					return fmt.Errorf("unsupported XPath %q for XML: only /* and //@* are supported", key)
				}
			}
			if curr == 2 {
				// we are inside a regex
				key = fmt.Sprintf("/%s/", key)
			}
			if isNegation {
				err = rp.rule.AddVariableNegation(v, key)
			} else {
				err = rp.rule.AddVariable(v, key, isCount)
			}
			if err != nil {
				return err
			}
			switch {
			case curr == 1 && (literalSlash || !quotedKey):
				rp.warnOneSidedSlashKey(v, key)
			case curr == 2 && !quotedKey && regexLooksLikeTargets(curKey):
				rp.warnKey(v, key, "regex key looks like several targets; quote it if the '|' or ',' belongs to the regex, or close or remove the slash if you meant separate targets")
			}
			literalSlash = false
			curVar = nil
			curKey = nil
			isCount = false
			isNegation = false
			curr = 0
			continue
		}
		switch curr {
		case 0:
			switch c {
			case '!':
				isNegation = true
			case '&':
				isCount = true
			case ':':
				curr = 1
			default:
				curVar = append(curVar, c)
			}
		case 1:
			switch {
			case startsXPath(curVar, curKey):
				// We are starting a XPATH
				curr = 3
				curKey = append(curKey, c)
			case c == '/' && len(curKey) == 0:
				// A regex starts only at the first character of a key; elsewhere a slash is literal.
				// An unquoted key with no closing slash anywhere after it is literal too (#1880).
				if isquoted || i < lastSlash {
					curr = 2
				} else {
					literalSlash = true
					curKey = append(curKey, c)
				}
			case c == '\'' && isquoted:
				// closing quote of a quoted plain key (end or next target)
				if i+1 < len(vars) && (vars[i+1] == '|' || vars[i+1] == ',') {
					closedPlainQuote = true
				} else {
					curKey = append(curKey, c)
				}
			case c == '\'':
				// we start a quoted regex
				// we go back to the loop to find /
				isquoted = true
			default:
				curKey = append(curKey, c)
			}
		case 2:
			// REGEX
			switch {
			case c == '/' && !isEscaped:
				// unescaped / will stop the regex
				curr = 1
			case c == '\\':
				curKey = append(curKey, '\\')
				isEscaped = !isEscaped
			default:
				curKey = append(curKey, c)
				if isEscaped {
					isEscaped = false
				}
			}
		case 3:
			// XPATH
			curKey = append(curKey, c)
		}
	}
	return nil
}

// warnOneSidedSlashKey warns about a plain key with a slash at one end only. ModSecurity reads it as a
// literal name, and so does Coraza, but it is likely a regex with a missing slash.
func (rp *RuleParser) warnOneSidedSlashKey(v variables.RuleVariable, key string) {
	switch {
	case strings.HasPrefix(key, "/"):
		rp.warnKey(v, key, "variable key starts with a slash but has no closing slash, so it is read as a literal name; a regex key needs a closing slash too")
	case strings.HasSuffix(key, "/"):
		rp.warnKey(v, key, "variable key ends with a slash but does not start with one, so it is read as a literal name; a regex key needs an opening slash too")
	}
}

// warnKey logs a load warning about a variable key.
func (rp *RuleParser) warnKey(v variables.RuleVariable, key, msg string) {
	if rp.options.WAF == nil || rp.options.WAF.Logger == nil {
		return
	}
	rp.options.WAF.Logger.Warn().Str("collection", v.Name()).Str("key", key).Msg(msg)
}

// regexLooksLikeTargets reports whether the body of an unquoted regex key holds an unescaped '|' or ','
// followed by an optional '!' or '&', a variable name in any case, and then ':'.
// ARGS:/bar|ARGS:foo/ is such a key: it reads like two targets, but the parser takes it as one regex.
func regexLooksLikeTargets(body []byte) bool {
	escaped := false
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case escaped:
			escaped = false
		case c == '\\':
			escaped = true
		case c == '|' || c == ',':
			start := i + 1
			if start < len(body) && (body[start] == '!' || body[start] == '&') {
				start++
			}
			end := start
			for end < len(body) && isVariableNameByte(body[end]) {
				end++
			}
			if end == start || end == len(body) || body[end] != ':' {
				continue
			}
			if _, err := variables.Parse(string(body[start:end])); err == nil {
				return true
			}
		}
	}
	return false
}

// startsXPath reports whether the next character starts an XPath key: the first one of an XML or JSON key.
func startsXPath(curVar, curKey []byte) bool {
	return len(curKey) == 0 && (string(curVar) == "XML" || string(curVar) == "JSON")
}

func isVariableNameByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// lastRegexClose returns the index of the last slash in vars that would close a
// regex key: one not escaped by an odd run of backslashes. It returns -1 if there is none.
func lastRegexClose(vars string) int {
	last := -1
	escaped := false
	for i := 0; i < len(vars); i++ {
		switch {
		case vars[i] == '\\':
			escaped = !escaped
		case vars[i] == '/' && !escaped:
			last = i
		default:
			escaped = false
		}
	}
	return last
}

// ParseOperator parses a seclang formatted operator string
// keepsTrailingBlank reports whether the operator compares its argument as text,
// where a trailing blank is part of the argument (@within .a .b<space>).
func keepsTrailingBlank(op string) bool {
	op = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(op, "!"), "@"))
	switch op {
	case "rx", "within", "contains", "strmatch", "streq", "beginswith", "endswith":
		return true
	}
	return false
}

// A operator must begin with @ (like @rx), if no operator is specified, rx
// will be used. Everything after the operator will be used as operator argument
func (rp *RuleParser) ParseOperator(operator string) error {
	// Blanks after an optional "!" and before the name are not part of a pattern.
	negation := ""
	if rest, ok := strings.CutPrefix(operator, "!"); ok {
		negation = "!"
		operator = rest
	}
	operator = strings.TrimLeftFunc(operator, unicode.IsSpace)
	if !strings.HasPrefix(operator, "@") {
		// default operator @RX
		operator = "@rx " + operator
	}
	operator = negation + operator

	// We clone strings to ensure a slice into larger rule definition isn't kept in
	// memory just to store operator information.
	opRaw, opdataRaw, _ := strings.Cut(operator, " ")
	op := strings.TrimSpace(opRaw)
	opdata := strings.TrimLeftFunc(opdataRaw, unicode.IsSpace)
	if !keepsTrailingBlank(op) {
		opdata = strings.TrimRightFunc(opdata, unicode.IsSpace)
	}

	if op[0] == '@' {
		// we trim @
		op = op[1:]
	} else if len(op) > 2 && op[0] == '!' && op[1] == '@' {
		// we trim !@
		op = op[2:]
	}

	if op == "rx" && opRaw[0] == '!' {
		// A negated @rx describes the whole value: ^ and $ must not match per line, also
		// in a build with coraza.rule.regex_multiline.
		opdata = "(?-m)" + opdata
	}

	opts := plugintypes.OperatorOptions{
		Arguments: opdata,
		Path: []string{
			rp.options.ParserConfig.ConfigDir,
		},
		Root:     rp.options.ParserConfig.Root,
		Datasets: rp.options.Datasets,
	}
	if rp.options.WAF != nil {
		opts.Memoizer = rp.options.WAF.Memoizer()
		opts.RxPreFilterEnabled = rp.options.WAF.RxPreFilterEnabled
		opts.ArgumentLimit = rp.options.WAF.ArgumentLimit
	}

	if wd := rp.options.ParserConfig.WorkingDir; wd != "" {
		opts.Path = append(opts.Path, wd)
	}

	opfn, err := operators.Get(op, opts)
	if err != nil {
		return err
	}
	rp.rule.SetOperator(opfn, opRaw, opdata)
	rp.rule.AddMacroVariables(opdata, true)
	return nil
}

// ParseDefaultActions parses a list of actions separated by a comma
// and assigns it to the specified phase.
// Default Actions MUST contain a phase
// Only one phase can be specified per WAF instance
// A disruptive action is required to be specified
// Each rule on the indicated phase will inherit the previously declared actions
// If the user overwrites the default actions, the default actions will be overwritten
func (rp *RuleParser) ParseDefaultActions(actions string) error {
	var logger debuglog.Logger
	if rp.options.WAF != nil {
		logger = rp.options.WAF.Logger
	}
	act, err := parseActions(logger, actions)
	if err != nil {
		return err
	}
	phase := types.RulePhase(0)
	defaultDisruptive := ""
	for _, action := range act {
		if action.Key == "phase" {
			phase, err = types.ParseRulePhase(action.Value)
			if err != nil {
				return err
			}
			continue
		}
		if action.Atype == plugintypes.ActionTypeDisruptive {
			defaultDisruptive = action.Key
		}
		// SecDefaultActions can not contain metadata actions
		if action.Atype == plugintypes.ActionTypeMetadata {
			return fmt.Errorf("SecDefaultAction must not contain metadata actions: %s", actions)
		}
		// Transformations are not suitable to be part of the default actions defined by SecDefaultActions
		if action.Key == "t" {
			return fmt.Errorf("SecDefaultAction must not contain transformation actions: %s", actions)
		}
	}
	if phase == 0 {
		return fmt.Errorf("SecDefaultAction must contain a phase")
	}
	if defaultDisruptive == "" {
		return fmt.Errorf("SecDefaultAction must contain a disruptive action: %s", actions)
	}
	if defaultDisruptive == "block" {
		return fmt.Errorf("SecDefaultAction must not use block: %s", actions)
	}
	if rp.defaultActions[types.RulePhase(phase)] != nil {
		return fmt.Errorf("SecDefaultAction already defined for this phase: %s", actions)
	}
	rp.defaultActions[types.RulePhase(phase)] = act
	return nil
}

// ParseActions parses a comma separated list of actions:arguments
// Arguments can be wrapper inside quotes
func (rp *RuleParser) ParseActions(actions string) error {
	act, err := parseActions(rp.options.WAF.Logger, actions)
	if err != nil {
		return err
	}
	return rp.applyParsedActions(act)
}

// applyParsedActions applies a list of already-parsed actions to the rule.
//
// This is a helper method used internally by ParseActions and directive handlers
// (such as SecRuleUpdateActionById) to avoid code duplication. It's useful when
// actions have been parsed once for inspection and need to be applied without
// re-parsing, avoiding redundant parsing operations.
//
// The method validates that none of the actions are disabled, executes metadata
// actions, merges with default actions for the rule's phase, and initializes
// all actions on the rule.
func (rp *RuleParser) applyParsedActions(act []ruleAction) error {
	disabledActions := rp.options.ParserConfig.DisabledRuleActions
	// check if forbidden action:
	for _, a := range act {
		if utils.InSlice(a.Key, disabledActions) {
			return fmt.Errorf("%s rule action is disabled", a.Key)
		}
	}
	// first we execute metadata rules
	for _, a := range act {
		if a.Atype == plugintypes.ActionTypeMetadata {
			if err := a.F.Init(rp.rule, a.Value); err != nil {
				return fmt.Errorf("failed to init action %s: %s", a.Key, err.Error())
			}
		}
	}

	// if the rule is missing the phase, the default phase assigned is phase 2 (See NewRule())
	phase := rp.rule.Phase_
	// A chain member has no phase of its own and runs in the phase of its starter,
	// so it inherits that phase's default actions.
	if rp.options.WAF != nil {
		if parent := getLastRuleExpectingChain(rp.options.WAF); parent != nil {
			phase = parent.Phase_
		}
	}

	own := act
	defaults := rp.defaultActions[phase]
	if defaults != nil {
		act = mergeActions(act, defaults)
	}

	for _, action := range act {
		// now we evaluate non-metadata actions
		if action.Atype == plugintypes.ActionTypeMetadata {
			continue
		}
		if err := action.F.Init(rp.rule, action.Value); err != nil {
			return err
		}
		if actionsmod.IsTransformationAction(action.F) {
			continue
		}
		if err := rp.rule.AddAction(action.Key, action.F); err != nil {
			return err
		}
		rp.rule.AddMacroVariables(action.Value, false)
	}
	rp.rule.Audit = auditMark(rp.rule.Audit, own, defaults)
	return nil
}

// auditMark returns whether a match of the rule marks the transaction for the audit log.
// The rule's own actions decide first, then its default actions, then current. Within one
// list the order of the actions does not matter: noauditlog clears the mark, nolog clears
// it unless the list also carries auditlog, and auditlog sets it. log does not decide, so a
// rule with log keeps an inherited noauditlog, and a rule with nolog is not marked by an
// inherited auditlog. See seclang-spec 08-actions.md#log and #nolog.
func auditMark(current bool, own, defaults []ruleAction) bool {
	if mark, ok := listAuditMark(own); ok {
		return mark
	}
	if mark, ok := listAuditMark(defaults); ok {
		return mark
	}
	return current
}

// listAuditMark returns the audit mark one action list sets, and false for ok when it sets none.
func listAuditMark(actions []ruleAction) (mark, ok bool) {
	var auditlog, noAuditlog, nolog bool
	for _, a := range actions {
		switch strings.ToLower(a.Key) {
		case "auditlog":
			auditlog = true
		case "noauditlog":
			noAuditlog = true
		case "nolog":
			nolog = true
		}
	}
	switch {
	case noAuditlog:
		return false, true
	case auditlog:
		return true, true
	case nolog:
		return false, true
	}
	return false, false
}

// Rule returns the compiled rule
func (rp *RuleParser) Rule() *corazawaf.Rule {
	return rp.rule
}

// RuleOptions contains the options used to compile a rule
type RuleOptions struct {
	WithOperator bool
	WAF          *corazawaf.WAF
	ParserConfig ParserConfig
	Raw          string
	Directive    string
	Data         string
	Datasets     map[string][]string
}

// ParseRule parses a rule from a string
// The string must match the seclang format
// In case WithOperator is false, the rule will be parsed without operator
// This function is created for external plugins directives
func ParseRule(options RuleOptions) (*corazawaf.Rule, error) {
	if strings.TrimSpace(options.Data) == "" {
		return nil, errors.New("empty rule")
	}

	var err error
	rule := corazawaf.NewRule()
	// log is the default, so a rule marks the transaction unless an action says otherwise.
	rule.Audit = true
	if options.WAF != nil {
		rule.SetMemoizer(options.WAF.Memoizer())
	}
	rp := RuleParser{
		options:        options,
		rule:           rule,
		defaultActions: map[types.RulePhase][]ruleAction{},
	}
	var defaultActionsRaw []string
	// Default actions are persisted only inside the ParserConfig, therefore they are parsed every time a rule is parsed
	// and not just once when the SecDefaultAction is read.
	if options.ParserConfig.HasRuleDefaultActions {
		defaultActionsRaw = options.ParserConfig.RuleDefaultActions
	}
	disabledRuleOperators := options.ParserConfig.DisabledRuleOperators
	for _, da := range defaultActionsRaw {

		err = rp.ParseDefaultActions(da)
		if err != nil {
			return nil, err
		}
	}
	// A phase without SecDefaultAction gets the hardcoded defaultActions, as in ModSecurity.
	for phase := types.PhaseRequestHeaders; phase <= types.PhaseLogging; phase++ {
		if rp.defaultActions[phase] == nil {
			err = rp.ParseDefaultActions(fmt.Sprintf("phase:%d,%s", phase, defaultActions))
			if err != nil {
				return nil, err
			}
		}
	}
	// rawActions holds the user-specified action string before SecDefaultAction
	// merging. Used below to detect explicitly-specified disruptive actions on
	// chain-member rules without being confused by inherited default actions.
	rawActions := ""

	if options.WithOperator {
		vars, operator, acts, err := parseActionOperator(options.Data)
		if err != nil {
			return nil, err
		}
		if utils.InSlice(operator, disabledRuleOperators) {
			return nil, fmt.Errorf("%s rule operator is disabled", operator)
		}
		if err := rp.ParseVariables(vars); err != nil {
			return nil, err
		}
		if err := rp.ParseOperator(operator); err != nil {
			return nil, err
		}
		rawActions = acts
		if acts != "" {
			if err := rp.ParseActions(acts); err != nil {
				return nil, err
			}
		} else if err := rp.applyParsedActions(nil); err != nil {
			// A rule with no action list still gets the default actions.
			return nil, err
		}
	} else {
		// quoted actions separated by comma (,)
		rawActions = utils.MaybeRemoveQuotes(options.Data)
		err = rp.ParseActions(rawActions)
		if err != nil {
			return nil, err
		}
	}
	rule = rp.Rule()
	rule.File_ = options.ParserConfig.ConfigFile
	rule.Line_ = options.ParserConfig.LastLine

	if parent := getLastRuleExpectingChain(options.WAF); parent != nil {
		parsed, _ := parseActions(options.WAF.Logger, rawActions)
		if hasDisruptiveActions(parsed) {
			// Drop the whole pending chain so a suppressed error leaves no partial
			// chain in the rule graph that could absorb the next top-level rule.
			options.WAF.Rules.DiscardPendingChain()
			return nil, fmt.Errorf("disruptive actions can only be specified in the chain starter rule (parent id: %d)", parent.ID_)
		}
		if hasSkipActions(parsed) {
			options.WAF.Rules.DiscardPendingChain()
			return nil, fmt.Errorf("skip and skipAfter can only be specified in the chain starter rule (parent id: %d)", parent.ID_)
		}
		rule.ParentID_ = parent.ID_
		// While the ID_ will be kept to 0 being a chain rule, the LogID_ is meant to be
		// the printable ID that represents the chain rule, therefore the parent's ID is inherited.
		rule.LogID_ = parent.LogID_
		lastChain := parent
		for lastChain.Chain != nil {
			lastChain = lastChain.Chain
		}
		// TODO we must remove defaultactions from chains
		rule.Phase_ = 0
		lastChain.Chain = rule
		// TODO: parent points into the RuleGroup's rule slice (see getLastRuleExpectingChain),
		// so this updates the stored rule; if that ever returned a copy, chainMinPhase would be
		// lost silently. Move chain attachment and this recompute into RuleGroup, next to
		// DiscardPendingChain, so the recompute cannot be skipped and seclang stops relying
		// on the slice layout.
		parent.ComputeChainMinPhase()
		// This way we store the raw rule in the parent
		parent.Raw_ += " \n" + options.Raw
		return nil, nil
	} else {
		// we only want Raw for the parent
		rule.Raw_ = options.Raw
	}
	return rule, nil
}

func parseActionOperator(data string) (vars string, op string, actions string, err error) {
	// Space and tab both separate the parts of a rule.
	data = strings.Trim(data, " \t")
	varsEnd := strings.IndexAny(data, " \t")
	if varsEnd == -1 {
		return "", "", "", fmt.Errorf("invalid format for rule with operator: %q", data)
	}
	vars = data[:varsEnd]

	rest := strings.TrimLeft(data[varsEnd:], " \t")

	if len(rest) == 0 || rest[0] != '"' {
		return "", "", "", fmt.Errorf("invalid operator for rule with operator: %q", data)
	}

	op, rest, err = cutQuotedString(rest)
	if err != nil {
		return
	}
	op = utils.MaybeRemoveQuotes(op)
	op = utils.UnescapeQuotedString(op)

	rest = strings.TrimLeft(rest, " \t")
	if len(rest) == 0 {
		// No actions
		return
	}

	if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
		return "", "", "", fmt.Errorf("invalid actions for rule with operator: %q", data)
	}
	// The action list ends at its first unescaped closing quote; nothing else may follow.
	list, after, cerr := cutQuotedString(rest)
	if cerr != nil || strings.TrimLeft(after, " ") != "" {
		return "", "", "", fmt.Errorf("invalid actions for rule with operator: %q", data)
	}
	actions = utils.MaybeRemoveQuotes(list)

	return
}

func cutQuotedString(s string) (string, string, error) {
	if len(s) == 0 || s[0] != '"' {
		return "", "", fmt.Errorf("expected quoted string: %q", s)
	}

	previousEscapeCount := 0
	for i := 1; i < len(s); i++ {
		// Search until first quote that isn't part of an escape sequence.
		// track the longest sequence of backslashes preceding the quote
		// reset the count when a non-backslash character is encountered
		if s[i] != '"' {
			if s[i] == '\\' {
				previousEscapeCount++
			} else {
				previousEscapeCount = 0
			}
			continue
		}
		// if the number of backslashes is odd, it's an escape sequence
		if previousEscapeCount%2 == 1 {
			previousEscapeCount = 0
			continue
		}

		return s[:i+1], s[i+1:], nil
	}

	return "", "", fmt.Errorf("expected terminating quote: %q", s)
}

func getLastRuleExpectingChain(w *corazawaf.WAF) *corazawaf.Rule {
	rules := w.Rules.GetRules()
	if len(rules) == 0 {
		return nil
	}

	lastRule := &rules[len(rules)-1]
	parent := lastRule
	for parent.Chain != nil {
		parent = parent.Chain
	}
	// chain rules with ID -1 are not processed
	if parent.HasChain && parent.Chain == nil {
		return lastRule
	}

	return nil
}

const unset = -1

// parseActions will assign the function name, arguments and
// function (pkg.actions) for each action split by comma (,)
// Action arguments are allowed to wrap values between colons(”)
func parseActions(logger debuglog.Logger, actions string) ([]ruleAction, error) {
	var res []ruleAction
	disruptiveActionIndex := unset
	unclosedQuotes, splitAfterQuote, textAfterQuote, err := splitActions(actions, func(key, val string) error {
		var err error
		res, disruptiveActionIndex, err = appendRuleAction(res, key, val, disruptiveActionIndex)
		return err
	})
	if unclosedQuotes {
		// TODO(4.x): evaluate returning an error. It currently is a warning in order to don't make it a breaking change
		if logger != nil {
			logger.Warn().Str("actions", actions).Msg("unclosed quotes in action line")
		}
	}
	if splitAfterQuote {
		// TODO(4.x): evaluate returning an error. It currently is a warning in order to don't make it a breaking change
		if logger != nil {
			logger.Warn().Str("actions", actions).Msg("missing comma after the closing quote of an action value, the next action is parsed on its own")
		}
	}
	if textAfterQuote && !unclosedQuotes {
		// TODO(4.x): evaluate returning an error. It currently is a warning in order to don't make it a breaking change
		// The text after the closing quote becomes part of the value, so a missing comma hides the next action.
		if logger != nil {
			logger.Warn().Str("actions", actions).Msg("text after closing quote in action line, a comma may be missing")
		}
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

// startsWithAction reports whether rest, which follows the closing quote of an action
// value, goes on with the name of a registered action instead of a comma or the end.
func startsWithAction(rest string) bool {
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" || rest[0] == ',' {
		return false
	}
	if end := strings.IndexAny(rest, ":,"); end != -1 {
		rest = rest[:end]
	}
	_, err := actionsmod.Get(strings.ToLower(strings.TrimSpace(rest)))
	return err == nil
}

// splitActions splits an action list on commas, honouring quotes and escapes,
// and calls fn with the raw key and value of each action. It stops at the first
// error returned by fn. unclosedQuotes reports a quote left open at the end of
// the list; it is only set once every action but the last has been handled.
// splitAfterQuote reports that a quoted value was followed by a known action
// name without a separating comma, so the action was split off on its own.
// textAfterQuote reports that something other than a comma or blanks followed
// the closing quote of a value, whether or not it was split off.
func splitActions(actions string, fn func(key, val string) error) (unclosedQuotes, splitAfterQuote, textAfterQuote bool, err error) {
	beforeKey := -1 // index before first char of key
	afterKey := -1  // index after last char of key and before first char of value

	inQuotes := false
	// closedQuote: a quoted value was just closed and no comma has followed yet.
	closedQuote := false
	escaped := false // inside quotes: the previous character was an unescaped backslash

	for i := 1; i < len(actions); i++ {
		c := actions[i]
		if inQuotes {
			// A backslash escapes exactly the next character, so \\' closes the value.
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '\'' {
				// Inside quotes, any unescaped quote closes the value; one found before the
				// next comma is reported as text after the close below, not reopened.
				inQuotes = false
				closedQuote = true
				if startsWithAction(actions[i+1:]) {
					// A comma is missing after the quoted value: end the value here, as the next
					// text is a known action, instead of folding it into the value.
					if err := fn(actions[beforeKey+1:afterKey], actions[afterKey+1:i+1]); err != nil {
						return false, false, false, err
					}
					beforeKey = i
					afterKey = -1
					closedQuote = false
					splitAfterQuote = true
				}
			}
			continue
		}
		if actions[i-1] == '\\' && c != ',' {
			// Escaped character, no need to process (a comma still separates actions)
			continue
		}
		if c == '\'' {
			if closedQuote {
				// A further quote before the next comma is text, not a reopened value.
				textAfterQuote = true
			} else if afterKey != -1 && strings.TrimSpace(actions[afterKey+1:i]) == "" {
				// A quote opens a quoted value only at its start; elsewhere (tag:O'Reilly) it is text.
				inQuotes = true
			}
			continue
		}
		if closedQuote && c != ',' && c != ' ' && c != '\t' {
			textAfterQuote = true
		}
		switch c {
		case ':':
			if afterKey != -1 {
				// Reading value, no need to process
				continue
			}
			afterKey = i
		case ',':
			var val string
			if afterKey == -1 {
				// No value, we only have a key
				afterKey = i
			} else {
				val = actions[afterKey+1 : i]
			}
			if err := fn(actions[beforeKey+1:afterKey], val); err != nil {
				return false, splitAfterQuote, textAfterQuote, err
			}
			beforeKey = i
			afterKey = -1
			closedQuote = false
		}
	}
	var val string
	if afterKey == -1 {
		// No value, we only have a key
		afterKey = len(actions)
	} else {
		val = actions[afterKey+1:]
	}
	err = fn(actions[beforeKey+1:afterKey], val)
	return inQuotes, splitAfterQuote, textAfterQuote, err
}

// trailingQuoted returns the content of the double-quoted string that ends
// data, or "" when data does not end with one.
func trailingQuoted(data string) string {
	data = strings.TrimRight(data, " ")
	if len(data) < 2 || data[len(data)-1] != '"' {
		return ""
	}
	for i := len(data) - 2; i >= 0; i-- {
		if data[i] != '"' {
			continue
		}
		backslashes := 0
		for j := i - 1; j >= 0 && data[j] == '\\'; j-- {
			backslashes++
		}
		if backslashes%2 == 0 {
			return data[i+1 : len(data)-1]
		}
	}
	return ""
}

// declaresChain reports whether the actions of a SecRule (withOperator) or
// SecAction directive include chain. It only splits the action list, so it
// works for a rule that fails to compile, unknown actions included.
func declaresChain(data string, withOperator bool) bool {
	actions := utils.MaybeRemoveQuotes(data)
	if withOperator {
		_, _, acts, err := parseActionOperator(data)
		if err != nil {
			// The rule is malformed; fall back to its last quoted argument,
			// or to its last token when the actions are not quoted.
			acts = trailingQuoted(data)
			if acts == "" {
				trimmed := strings.TrimRight(data, " ")
				if i := strings.LastIndexByte(trimmed, ' '); i >= 0 {
					acts = trimmed[i+1:]
				}
			}
		}
		actions = acts
	}
	found := false
	_, _, _, _ = splitActions(actions, func(key, _ string) error {
		if strings.EqualFold(strings.TrimSpace(key), "chain") {
			found = true
		}
		return nil
	})
	return found
}

func appendRuleAction(res []ruleAction, key string, val string, disruptiveActionIndex int) ([]ruleAction, int, error) {
	key = strings.ToLower(strings.TrimSpace(key))
	val = strings.TrimSpace(val) // We may want to keep case sensitive values (e.g. Messages)
	singleQuoted := len(val) > 1 && val[0] == '\'' && val[len(val)-1] == '\''
	val = utils.MaybeRemoveQuotes(val)
	if singleQuoted {
		// splitActions stepped over each \' to find the end of the value.
		val = strings.ReplaceAll(val, `\'`, `'`)
	}
	val = utils.UnescapeQuotedString(val)
	f, err := actionsmod.Get(key)
	if err != nil {
		return res, unset, err
	}
	if f.Type() == plugintypes.ActionTypeDisruptive && disruptiveActionIndex != unset {
		// There can only be one disruptive action per rule (if there are multiple disruptive
		// actions present, or inherited, only the last one will take effect).
		// Therefore, if we encounter another disruptive action, we replace the previous one.
		res[disruptiveActionIndex] = ruleAction{
			Key:   key,
			Value: val,
			F:     f,
			Atype: f.Type(),
		}
	} else {
		if f.Type() == plugintypes.ActionTypeDisruptive {
			disruptiveActionIndex = len(res)
		}
		res = append(res, ruleAction{
			Key:   key,
			Value: val,
			F:     f,
			Atype: f.Type(),
		})
	}
	return res, disruptiveActionIndex, nil
}

/*
So here is my research:
SecDefaultAction must contain a phase and a disruptive action
They will only be merged if the match the same phase
If the rule disruptive action is block it will inherit the defaultaction disruptive actions
DefaultAction's disruptive action will be added to the rule only if there is no DA or DA is block
If we have:
SecDefaultAction "phase:2,deny,status:403,log"
Then we have a Rule:
SecAction "id:1, phase:2, block, nolog"
The rule ID 1 will inherit default actions and become
SecAction "id:1, phase:2, status:403, log, nolog, deny"
In the future I shall optimize that redundant log and nolog, it won't actually change anything but would look cooler
*/
func mergeActions(origin []ruleAction, defaults []ruleAction) []ruleAction {
	var res []ruleAction
	var da ruleAction // Disruptive action
	for _, action := range defaults {
		if action.Atype == plugintypes.ActionTypeDisruptive {
			da = action
			continue
		}
		if action.Atype == plugintypes.ActionTypeMetadata {
			continue
		}
		res = append(res, action)
	}
	hasDa := false
	for _, action := range origin {
		if action.Atype == plugintypes.ActionTypeDisruptive {
			if action.Key != "block" {
				hasDa = true
				// We add the default rule DA in case this is no block
				res = append(res, action)
			}
		} else {
			res = append(res, action)
		}
	}
	if !hasDa {
		// We add the default disruptive action if there is no DA in rule or DA is block
		res = append(res, da)
	}

	return res
}
