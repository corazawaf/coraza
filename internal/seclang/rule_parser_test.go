// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/types"
)

func TestInvalidRule(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)

	err := p.FromString("")
	if err != nil {
		t.Errorf("unexpected error: %s", err.Error())
	}

	err = p.FromString("SecRule ")
	if err == nil {
		t.Error("expected malformed rule error")
	}
}

func TestVariables(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)

	// single variable with key
	err := p.FromString(`SecRule REQUEST_HEADERS:test "" "id:1"`)
	if err != nil {
		t.Error(err)
	}
	err = p.FromString(`SecRule &REQUEST_COOKIES_NAMES:'/^(?:phpMyAdminphp|MyAdmin_https)$/' "" "id:2"`)
	if err != nil {
		t.Error(err)
	}
	err = p.FromString(`SecRule &REQUEST_COOKIES_NAMES:'/^(?:phpMyAdminphp|MyAdmin_https)$/'|ARGS:test "" "id:3"`)
	if err != nil {
		t.Error(err)
	}
	err = p.FromString(`SecRule &REQUEST_COOKIES_NAMES:'/.*/'|ARGS:/a|b/ "" "id:4"`)
	if err != nil {
		t.Error(err)
	}

	err = p.FromString(`SecRule &REQUEST_COOKIES_NAMES:'/.*/'|ARGS:/a|b/|XML:/*|ARGS|REQUEST_HEADERS "" "id:5"`)
	if err != nil {
		t.Error(err)
	}

	err = p.FromString(`SecRule XML:/*|XML://@* "" "id:6"`)
	if err != nil {
		t.Error(err)
	}

	err = p.FromString(`SecRule REQUEST_HEADERS "@rx C:\\" "id:7"`)
	if err != nil {
		t.Error(err)
	}

	err = p.FromString(`SecRule REQUEST_HEADERS "@contains \"" "id:8"`)
	if err != nil {
		t.Error(err)
	}
}

func TestVariableCases(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	err := p.FromString(`SecRule REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|!REQUEST_COOKIES:/_pk_ref/|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/* "" "id:7,pass"`)
	if err != nil {
		t.Error(err)
	}
}

func TestSecRuleInlineVariableNegation(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	err := p.FromString(`
		SecRule REQUEST_URI|!REQUEST_COOKIES "abc" "id:7,phase:2"
	`)
	if err != nil {
		t.Error(err)
	}

	err = p.FromString(`
		SecRule REQUEST_URI|!REQUEST_COOKIES:xyz "abc" "id:8,phase:2"
	`)
	if err != nil {
		t.Error(err)
	}

	err = p.FromString(`
		SecRule REQUEST_URI|!REQUEST_COOKIES: "abc" "id:9,phase:2"
	`)
	expectedErr := "failed to compile the directive"
	if !strings.Contains(err.Error(), expectedErr) {
		t.Errorf("unexpected error, want %q, got %q", expectedErr, err.Error())
	}
}

func TestSecRuleUpdateTargetVariableNegation(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	err := p.FromString(`
		SecRule REQUEST_URI|REQUEST_COOKIES "abc" "id:7,phase:2"
		SecRuleUpdateTargetById 7 "!REQUEST_HEADERS:/xyz/"
		SecRuleUpdateTargetById 7 "!REQUEST_COOKIES:/xyz/"
	`)
	if err != nil {
		t.Error(err)
	}

	err = p.FromString(`
		SecRule REQUEST_URI|REQUEST_COOKIES "abc" "id:8,phase:2"
		SecRuleUpdateTargetById 8 "!REQUEST_HEADERS:"
	`)
	expectedErr := errors.New("unknown variable")
	if errors.Unwrap(err).Error() != expectedErr.Error() {
		t.Fatalf("unexpexted error, want %q, have %q", expectedErr, errors.Unwrap(err).Error())
	}

	// An undefined rule is skipped, as in ModSecurity
	err = p.FromString(`
		SecRule REQUEST_URI|REQUEST_COOKIES "abc" "id:9,phase:2"
		SecRuleUpdateTargetById 99 "!REQUEST_HEADERS:xyz"
	`)
	if err != nil {
		t.Fatalf("unexpected error updating an undefined rule: %v", err)
	}
}

func TestDefaultActionsErrors(t *testing.T) {
	testCases := map[string]struct {
		rules string
	}{
		"SecDefaultAction with bad actions": {
			rules: `SecDefaultAction "logauditlog,pass"`,
		},
		"Missing phase": {
			rules: `SecDefaultAction "log,auditlog,pass"`,
		},
		"Bad phase": {
			rules: `SecDefaultAction "phase:A,log,auditlog,pass"`,
		},
		"Missing disruptive action": {
			rules: `SecDefaultAction "phase:1,log,auditlog"`,
		},
		"SecDefaultAction with metadata action": {
			rules: `SecDefaultAction "phase:1,log,auditlog,pass,msg:'metadata action'"`,
		},
		"SecDefaultAction with a transformation": {
			rules: `SecDefaultAction "phase:1,log,auditlog,pass,t:none"`,
		},
		"SecDefaultAction with a transformation uppercase": {
			rules: `SecDefaultAction "phase:1,log,auditlog,pass,T:NoNe"`,
		},
		"Multiple SecDefaultAction for the same phase": {
			rules: `SecDefaultAction "phase:1,log,auditlog,pass"
			SecDefaultAction "phase:1,nolog,noauditlog,pass"`,
		},
	}
	for name, tCase := range testCases {
		t.Run(name, func(t *testing.T) {
			dummySecAction := `
			SecAction "id:1,phase:1" `
			waf := corazawaf.NewWAF()
			p := NewParser(waf)
			// SecDefaultActions are parsed only when a rule is parsed, thus we add a dummy SecAction
			err := p.FromString(tCase.rules + dummySecAction)
			if err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestDefaultActionsForPhase2Overridable(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	// A SecDefaultAction at phase:2 defined by the user has to override the hardcoded defaultActions
	err := p.FromString(`
	SecDefaultAction "phase:2,nolog,noauditlog,pass"
	SecAction "id:1,noauditlog"
	SecAction "id:2,phase:1"`)
	if err != nil {
		t.Errorf("unexpected error: %s", err.Error())
	}
	if waf.Rules.GetRules()[0].Log != false {
		t.Error("failed to set log to false")
	}
	if waf.Rules.GetRules()[0].Audit != false {
		t.Error("failed to set audit to false")
	}
	if waf.Rules.GetRules()[1].Log != true {
		t.Error("phase 1 rules should keep the hardcoded log default when only phase 2 is overridden")
	}
	if waf.Rules.GetRules()[1].Audit != true {
		t.Error("phase 1 rules should keep the hardcoded auditlog default when only phase 2 is overridden")
	}
}

func TestDefaultActionsForPhase2(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	// Via defaultActions variable, the default actions are hardcoded in Coraza for every phase.
	// Only a SecDefaultAction of the same phase should override it.
	err := p.FromString(`
	SecDefaultAction "phase:3,nolog,noauditlog,pass"
	SecAction "id:1,phase:1"
	SecAction "id:2,phase:2"
	SecAction "id:3,phase:3"
	SecAction "id:4,phase:4"
	SecAction "id:5,phase:5"`)
	if err != nil {
		t.Errorf("unexpected error: %s", err.Error())
	}
	for _, r := range waf.Rules.GetRules() {
		want := r.ID_ != 3
		if r.Log != want || r.Audit != want {
			t.Errorf("rule %d: log=%t audit=%t, want both %t", r.ID_, r.Log, r.Audit, want)
		}
	}
}

func TestArgumentsLimit(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)

	// single variable with key
	err := p.FromString(`SecArgumentsLimit 100`)
	if err != nil {
		t.Error(err)
	}
}

func TestInvalidOperatorRuleData(t *testing.T) {
	tests := []string{
		`ARGS`,
		`ARGS `,
		`ARGS notquoted "deny"`,
		`Args "op`,
		`ARGS "op" notquoted`,
		`Args "op" "`,
		`Args "op" "deny`,
	}
	for _, tc := range tests {
		tt := tc
		t.Run(tt, func(t *testing.T) {
			if _, _, _, err := parseActionOperator(tt); err == nil {
				t.Error("expected error")
			}
		})
	}
}

func TestParseActionOperatorUnescaping(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		wantOp string
	}{
		{
			name:   "escaped double quote",
			input:  `ARGS:id "@contains \"" "id:1,phase:1,deny,status:403"`,
			wantOp: `@contains "`,
		},
		{
			name:   "escaped backslash stays",
			input:  `REQUEST_HEADERS "@rx C:\\" "id:2"`,
			wantOp: `@rx C:\\`,
		},
		{
			name:   "no escapes",
			input:  `ARGS "@contains test" "id:3"`,
			wantOp: `@contains test`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, op, _, err := parseActionOperator(tt.input)
			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if op != tt.wantOp {
				t.Errorf("parseActionOperator() op = %q, want %q", op, tt.wantOp)
			}
		})
	}
}

func TestRawChainedRules(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	if err := p.FromString(`
	SecRule REQUEST_URI "abc" "id:7,phase:2,chain"
	SecRule REQUEST_URI "def" "chain"
	SecRule REQUEST_URI "ghi" ""
	`); err != nil {
		t.Errorf("unexpected error: %s", err.Error())
	}
	raw := waf.Rules.GetRules()[0].Raw()
	spl := strings.Split(raw, "\n")
	if len(spl) != 3 {
		t.Errorf("unexpected number of chained rules, want 3, have %d", len(spl))
	}
	for i, r := range spl {
		// we test that all lines begin with SecRule REQUEST_URI "
		if !strings.HasPrefix(r, "SecRule REQUEST_URI ") {
			t.Errorf("unexpected rule at line %d: %s", i, r)
		}
	}
}

// wantChainDisruptiveErr is the sentinel text every rejection must contain,
// distinguishing it from unrelated parse or init failures.
const wantChainDisruptiveErr = "disruptive actions can only be specified in the chain starter rule"

func TestChainedRuleDisruptiveActionRejected(t *testing.T) {
	// ModSecurity and compatible engines reject configs where a chained (non-starter)
	// rule carries a disruptive action. Coraza must do the same so that rule sets
	// behave identically across implementations.
	disruptiveActions := []string{"deny", "block", "allow", "pass", "redirect:'http://example.com'"}
	for _, da := range disruptiveActions {
		t.Run(da, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			p := NewParser(waf)
			err := p.FromString(`SecRule REQUEST_URI "abc" "id:100,phase:2,chain"
SecRule REQUEST_URI "def" "` + da + `"`)
			if err == nil {
				t.Fatalf("expected error for disruptive action %q on chain member, got nil", da)
			}
			if !strings.Contains(err.Error(), wantChainDisruptiveErr) {
				t.Errorf("wrong error for %q: want %q in error, got: %s", da, wantChainDisruptiveErr, err)
			}
		})
	}
}

func TestChainedRuleDisruptiveActionAllowedOnStarter(t *testing.T) {
	// Disruptive actions on the chain-starter rule are valid. Positive cases:
	// (a) explicit deny on the starter, empty-action member
	// (b) implicit phase-2 default (which injects "pass") with an empty-action member —
	//     the injected pass must NOT be mistaken for a user-specified disruptive action.
	tests := []struct {
		name  string
		rules string
	}{
		{
			name: "explicit deny on starter, empty member",
			rules: `SecRule REQUEST_URI "abc" "id:101,phase:2,deny,status:403,chain"
SecRule REQUEST_URI "def" ""`,
		},
		{
			name: "implicit default pass injected into member must not be flagged",
			rules: `SecRule REQUEST_URI "abc" "id:102,phase:2,chain"
SecRule REQUEST_URI "def" ""`,
		},
		{
			name: "explicit SecDefaultAction deny must not flag empty-action member",
			rules: `SecDefaultAction "phase:2,deny,status:403,log"
SecRule REQUEST_URI "abc" "id:103,phase:2,chain"
SecRule REQUEST_URI "def" ""`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			p := NewParser(waf)
			if err := p.FromString(tc.rules); err != nil {
				t.Errorf("unexpected error for %q: %s", tc.name, err)
			}
		})
	}
}

func TestChainedRuleDisruptiveActionDeepChain(t *testing.T) {
	// A disruptive action on the 2nd or 3rd link in a 3-rule chain must both be caught.
	tests := []struct {
		name  string
		rules string
	}{
		{
			name: "disruptive on second link",
			rules: `SecRule REQUEST_URI "abc" "id:300,phase:2,chain"
SecRule REQUEST_URI "def" "deny,chain"
SecRule REQUEST_URI "ghi" ""`,
		},
		{
			name: "disruptive on third link",
			rules: `SecRule REQUEST_URI "abc" "id:301,phase:2,chain"
SecRule REQUEST_URI "def" "chain"
SecRule REQUEST_URI "ghi" "deny"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			p := NewParser(waf)
			err := p.FromString(tc.rules)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), wantChainDisruptiveErr) {
				t.Errorf("wrong error for %s: want %q in error, got: %s", tc.name, wantChainDisruptiveErr, err)
			}
		})
	}
}

func TestChainedRuleDisruptiveActionDropsWholeChain(t *testing.T) {
	// When a chain-member is rejected the whole pending chain (starter + any
	// already-attached members) must be removed from the rule set, not just
	// patched. After the error the WAF must contain no rules, and a subsequent
	// top-level rule must load as a fresh independent rule.
	waf := corazawaf.NewWAF()
	p := NewParser(waf)

	_ = p.FromString(`SecRule REQUEST_URI "abc" "id:500,phase:2,chain"
SecRule REQUEST_URI "def" "deny"`)

	if got := len(waf.Rules.GetRules()); got != 0 {
		t.Errorf("expected 0 rules after rejected chain, got %d", got)
	}

	if err := p.FromString(`SecRule REQUEST_URI "xyz" "id:501,phase:2"`); err != nil {
		t.Fatalf("subsequent rule failed: %s", err)
	}
	rules := waf.Rules.GetRules()
	if len(rules) != 1 || rules[0].ID_ != 501 {
		t.Errorf("expected rule 501 to be standalone, got %v", rules)
	}
}

func TestChainedRuleDisruptiveActionErrorMentionsParentID(t *testing.T) {
	// The error message must identify the parent rule so authors can pinpoint
	// which chain needs fixing.
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	err := p.FromString(`SecRule REQUEST_URI "abc" "id:999,phase:2,chain"
SecRule REQUEST_URI "def" "deny"`)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), wantChainDisruptiveErr) {
		t.Errorf("wrong error: want %q, got: %s", wantChainDisruptiveErr, err)
	}
	if !strings.Contains(err.Error(), "999") {
		t.Errorf("error message should contain the parent rule id 999, got: %s", err.Error())
	}
}

func TestChainedRuleDisruptiveActionSecActionMember(t *testing.T) {
	// SecAction uses the !WithOperator parse path; disruptive actions on a
	// SecAction chain member must be caught just like SecRule members.
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	err := p.FromString(`SecRule REQUEST_URI "abc" "id:400,phase:2,chain"
SecAction "deny"`)
	if err == nil {
		t.Fatal("expected error for disruptive action on SecAction chain member, got nil")
	}
	if !strings.Contains(err.Error(), wantChainDisruptiveErr) {
		t.Errorf("wrong error: want %q, got: %s", wantChainDisruptiveErr, err)
	}
}

func TestParseRule(t *testing.T) {
	tests := []struct {
		name string
		vars string
		want int
	}{
		{"Does not contain escape characters", `ARGS_GET:/(test)/|REQUEST_XML`, 2},
		{"The last variable contains escape characters", `ARGS_GET|REQUEST_XML:/(test)\b/`, 2},
		{"Contains escape characters", `ARGS_GET:/(test\b)/|REQUEST_XML`, 2},
	}

	for _, tc := range tests {
		tt := tc
		t.Run(tt.name, func(t *testing.T) {
			rp := RuleParser{
				rule: corazawaf.NewRule(),
			}
			if err := rp.ParseVariables(tt.vars); err != nil {
				t.Error(err)
			}
			got := reflect.ValueOf(rp.rule).Elem().FieldByName("variables").Len()
			if got != tt.want {
				t.Error("variables parse error want", tt.want, "got", got)
			}
		})
	}
}

func TestNonSelectableCollection(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	err := p.FromString(`
	SecRule REQUEST_URI:foo "bar" "id:1,phase:1"
	`)
	if err == nil {
		t.Error("expected error")
	}
}

func TestParseActions(t *testing.T) {
	tests := []struct {
		name            string
		inputActions    string
		expectedLogLine string
		expectError     bool
	}{
		{
			name:         "Valid actions with ID and phase",
			inputActions: "id:1,phase:1,log,deny",
			expectError:  false,
		},
		{
			name:         "invalid action",
			inputActions: "id:1,phase:2,notvalidaction",
			expectError:  true,
		},
		{
			name:         "unclosed quotes",
			inputActions: "id:1,phase:2,log,deny,msg:'message not closed",
			// TODO(4.x): returning an error in Coraza 3.x would break all the installations with coraza.conf-recommended that comes
			// with an unclosed message in rule id 200003.
			expectError:     false,
			expectedLogLine: "[WARN] unclosed quotes",
		},
		{
			name:         "unclosed quotes #2",
			inputActions: "id:1,phase:2,log,deny,tag:'this_is_a_tag,logdata:'log data'",
			expectError:  false,
			// The tag value's quote closes at the apostrophe before "log data"; what follows
			// is now text after that close rather than a reopened, still-unclosed quote.
			expectedLogLine: "[WARN] text after closing quote",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rp := &RuleParser{
				rule:           corazawaf.NewRule(),
				defaultActions: map[types.RulePhase][]ruleAction{},
				options: RuleOptions{
					WAF: corazawaf.NewWAF(),
				},
			}
			logsBuf := &bytes.Buffer{}
			rp.options.WAF.Logger = debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(logsBuf)

			err := rp.ParseActions(tt.inputActions)
			if tt.expectError && err == nil {
				t.Errorf("expected error")
			} else if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %s", err.Error())
			}
			if tt.expectedLogLine == "" && logsBuf.Len() > 0 {
				t.Errorf("expected empty warn debug log, got %q", logsBuf.String())
			}
			if tt.expectedLogLine != "" && !strings.Contains(logsBuf.String(), tt.expectedLogLine) {
				t.Errorf("expected debug log containing %q, got %q", tt.expectedLogLine, logsBuf.String())
			}
		})
	}
}

func BenchmarkParseActions(b *testing.B) {
	actionsToBeParsed := "id:980170,phase:5,pass,t:none,noauditlog,msg:'Anomaly Scores:Inbound Scores - Outbound Scores',tag:test"
	for i := 0; i < b.N; i++ {
		_, _ = parseActions(nil, actionsToBeParsed)
	}
}

func TestIgnoredScriptRuleInChain(t *testing.T) {
	tests := map[string]struct {
		conf    string
		wantErr bool
	}{
		"script alone": {
			conf: `SecRuleScript "/f.lua" "id:1,phase:1,pass"
SecRule ARGS "x" "id:2,phase:1,pass"`,
		},
		"chain inside a quoted action value": {
			conf: `SecRuleScript "/f.lua" "id:1,phase:1,pass,msg:'a,chain,b'"
SecRule ARGS "x" "id:2,phase:1,pass"`,
		},
		"script starts chain": {
			conf: `SecRuleScript "/f.lua" "id:1,phase:1,pass,chain"
SecRule ARGS "x"`,
			wantErr: true,
		},
		"script is last link": {
			conf: `SecRule ARGS "x" "id:1,phase:1,pass,chain"
SecRuleScript "/f.lua"`,
			wantErr: true,
		},
		"script is middle link": {
			conf: `SecRule ARGS "x" "id:1,phase:1,pass,chain"
SecRuleScript "/f.lua" "chain"
SecRule ARGS "y"`,
			wantErr: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := NewParser(corazawaf.NewWAF()).FromString(tc.conf)
			if tc.wantErr && err == nil {
				t.Fatal("expected an error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestIgnoredCompilationErrorDropsWholeChain(t *testing.T) {
	// With SecIgnoreRuleCompilationErrors On, a faulty rule drops its whole chain:
	// no leftover link may attach to or replace a neighbouring rule.
	const before = `SecRule ARGS "a" "id:1,phase:2,deny"` + "\n"
	const after = "\n" + `SecRule ARGS "z" "id:9,phase:2,deny"`
	tests := map[string]string{
		"starter unknown variable": `SecRule NO_SUCH_VAR "a" "id:100,phase:1,pass,chain"
SecRule REQUEST_URI "b" "ctl:ruleEngine=Off"`,
		"starter duplicated id": `SecRule ARGS "a" "id:1,phase:2,deny,chain"
SecRule REQUEST_URI "b" "ctl:ruleEngine=Off"`,
		"last link unknown operator": `SecRule ARGS "a" "id:100,phase:2,pass,chain"
SecRule REQUEST_URI "@noSuchOperator b" "t:none"`,
		"middle link unknown action": `SecRule ARGS "a" "id:100,phase:2,pass,chain"
SecRule REQUEST_URI "b" "noSuchAction,chain"
SecRule REQUEST_URI "c" "ctl:ruleEngine=Off"`,
		"middle link disruptive": `SecRule ARGS "a" "id:100,phase:2,pass,chain"
SecRule REQUEST_URI "b" "pass,chain"
SecRule REQUEST_URI "c" "ctl:ruleEngine=Off"`,
		"unquoted actions": `SecRule NO_SUCH_VAR "a" id:100,phase:2,pass,chain
SecRule REQUEST_URI "b" "ctl:ruleEngine=Off"`,
		"action link": `SecRule NO_SUCH_VAR "a" "id:100,phase:2,pass,chain"
SecAction "chain,ctl:ruleEngine=Off"
SecRule REQUEST_URI "b" "t:none"`,
	}
	for name, chain := range tests {
		t.Run(name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			p := NewParser(waf)
			conf := "SecIgnoreRuleCompilationErrors On\n" + before + chain + after
			if err := p.FromString(conf); err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			rules := waf.Rules.GetRules()
			if len(rules) != 2 || rules[0].ID_ != 1 || rules[1].ID_ != 9 || rules[0].Chain != nil || rules[1].Chain != nil {
				t.Errorf("expected exactly rules 1 and 9 without links, got %d rules", len(rules))
			}
		})
	}
}

func TestRestpathTransformationWarning(t *testing.T) {
	tests := []struct {
		name            string
		rule            string
		wantWarnContain []string
		wantNoWarn      bool
	}{
		{
			name:            "REQUEST_URI with t:normalizePath warns",
			rule:            `SecRule REQUEST_URI "@restpath /users/{id}" "id:1,phase:1,pass,t:normalizePath"`,
			wantWarnContain: []string{"[WARN]", "@restpath on REQUEST_URI with t:normalizePath", "REQUEST_URI_RAW"},
		},
		{
			name:            "REQUEST_FILENAME with t:urlDecode warns",
			rule:            `SecRule REQUEST_FILENAME "@restpath /users/{id}" "id:2,phase:1,pass,t:urlDecode"`,
			wantWarnContain: []string{"[WARN]", "@restpath on REQUEST_FILENAME with t:urlDecode", "REQUEST_URI_RAW"},
		},
		{
			name:            "negated !@restpath on REQUEST_URI with t:normalizePath warns",
			rule:            `SecRule REQUEST_URI "!@restpath /users/{id}" "id:3,phase:1,pass,t:normalizePath"`,
			wantWarnContain: []string{"[WARN]", "@restpath on REQUEST_URI with t:normalizePath"},
		},
		{
			name:            "t:lowercase plus t:normalizePath warns for normalizePath",
			rule:            `SecRule REQUEST_URI "@restpath /users/{id}" "id:4,phase:1,pass,t:lowercase,t:normalizePath"`,
			wantWarnContain: []string{"[WARN]", "@restpath on REQUEST_URI with t:normalizePath"},
		},
		{
			name:       "REQUEST_URI with no transformation does not warn",
			rule:       `SecRule REQUEST_URI "@restpath /users/{id}" "id:5,phase:1,pass"`,
			wantNoWarn: true,
		},
		{
			name:       "REQUEST_URI with only t:lowercase does not warn",
			rule:       `SecRule REQUEST_URI "@restpath /users/{id}" "id:6,phase:1,pass,t:lowercase"`,
			wantNoWarn: true,
		},
		{
			name:       "REQUEST_URI with t:none clearing prior transformation does not warn",
			rule:       `SecRule REQUEST_URI "@restpath /users/{id}" "id:7,phase:1,pass,t:normalizePath,t:none,t:lowercase"`,
			wantNoWarn: true,
		},
		{
			name:       "REQUEST_URI_RAW with t:normalizePath does not warn",
			rule:       `SecRule REQUEST_URI_RAW "@restpath /users/{id}" "id:8,phase:1,pass,t:normalizePath"`,
			wantNoWarn: true,
		},
		{
			name:       "non-restpath operator with t:normalizePath does not warn",
			rule:       `SecRule REQUEST_URI "@rx /users/" "id:9,phase:1,pass,t:normalizePath"`,
			wantNoWarn: true,
		},
		{
			name:       "fully negated REQUEST_URI with REQUEST_URI_RAW does not warn",
			rule:       `SecRule REQUEST_URI|REQUEST_URI_RAW|!REQUEST_URI "@restpath /users/{id}" "id:10,phase:1,pass,t:urlDecode"`,
			wantNoWarn: true,
		},
		{
			name: "SecRuleUpdateActionById adding non-lowercase transformation warns",
			rule: "SecRule REQUEST_URI \"@restpath /users/{id}\" \"id:11,phase:1,pass\"\n" +
				"SecRuleUpdateActionById 11 \"t:urlDecode\"",
			wantWarnContain: []string{"[WARN]", "rule_id=11", "@restpath on REQUEST_URI with t:urlDecode"},
		},
		{
			name: "chain child @restpath rule logs parent rule_id",
			rule: "SecRule REQUEST_METHOD \"@streq GET\" \"id:12,phase:1,pass,chain\"\n" +
				"\tSecRule REQUEST_URI \"@restpath /users/{id}\" \"t:urlDecode\"",
			wantWarnContain: []string{"[WARN]", "rule_id=12", "@restpath on REQUEST_URI with t:urlDecode"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			logsBuf := &bytes.Buffer{}
			waf.Logger = debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(logsBuf)
			p := NewParser(waf)
			if err := p.FromString(tt.rule); err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			got := logsBuf.String()
			if tt.wantNoWarn {
				if got != "" {
					t.Errorf("expected no warning, got %q", got)
				}
				return
			}
			for _, sub := range tt.wantWarnContain {
				if !strings.Contains(got, sub) {
					t.Errorf("expected warning containing %q, got %q", sub, got)
				}
			}
		})
	}
}
