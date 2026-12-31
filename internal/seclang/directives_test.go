// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/environment"
	"github.com/corazawaf/coraza/v3/types"
)

func Test_NonImplementedDirective(t *testing.T) {
	rules := []string{
		`SecSensorId WAFSensor01`,
		`SecConnReadStateLimit 50 "!@ipMatch 127.0.0.1"`,
		`SecPcreMatchLimit 1500`,
		`SecPcreMatchLimitRecursion 1500`,
		`SecHttpBlKey whdkfieyhtnf`,
		`SecHashMethodRx HashHref "product_info|list_product"`,
		`SecHashMethodPm HashHref“product_info list_product”`,
		`SecHashParam "hmac"`,
		`SecHashKey "this_is_my_key" KeyOnly`,
		`SecHashEngine On`,
	}
	w := corazawaf.NewWAF()
	p := NewParser(w)
	for _, rule := range rules {
		err := p.FromString(rule)
		if err != nil {
			t.Errorf("failed to set directive: %s", rule)
		}
	}
}

func addRule(t *testing.T, waf *corazawaf.WAF, data string) {
	t.Helper()
	rule, err := ParseRule(RuleOptions{Data: data, WAF: waf, WithOperator: true})
	if err != nil {
		t.Fatalf("failed to parse rule %q: %v", data, err)
	}
	if err := waf.Rules.Add(rule); err != nil {
		t.Fatalf("failed to add rule %q: %v", data, err)
	}
}

func TestSecRuleRemoveById(t *testing.T) {
	t.Run("removes single rule by ID", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass"`)
		if err := directiveSecRuleRemoveByID(&DirectiveOptions{WAF: waf, Opts: "1000"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 0 {
			t.Errorf("expected 0 rules, got %d", waf.Rules.Count())
		}
	})

	t.Run("removes multiple rules by ID", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1001,phase:1,log,pass"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1002,phase:1,log,pass"`)
		if err := directiveSecRuleRemoveByID(&DirectiveOptions{WAF: waf, Opts: "1000 1002"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 1 {
			t.Errorf("expected 1 rule, got %d", waf.Rules.Count())
		}
		if waf.Rules.FindByID(1001) == nil {
			t.Errorf("expected rule 1001 to remain")
		}
	})

	t.Run("removes rules by range", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1001,phase:1,log,pass"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1002,phase:1,log,pass"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1003,phase:1,log,pass"`)
		if err := directiveSecRuleRemoveByID(&DirectiveOptions{WAF: waf, Opts: "1001-1002"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 2 {
			t.Errorf("expected 2 rules, got %d", waf.Rules.Count())
		}
		if waf.Rules.FindByID(1000) == nil || waf.Rules.FindByID(1003) == nil {
			t.Error("expected rules 1000 and 1003 to remain")
		}
	})

	t.Run("no-op when ID does not exist", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass"`)
		if err := directiveSecRuleRemoveByID(&DirectiveOptions{WAF: waf, Opts: "9999"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 1 {
			t.Errorf("expected 1 rule, got %d", waf.Rules.Count())
		}
	})
}

func TestSecRuleRemoveByMsg(t *testing.T) {
	t.Run("removes matching rule", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass,msg:'test-msg'"`)
		if err := directiveSecRuleRemoveByMsg(&DirectiveOptions{WAF: waf, Opts: "test-msg"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 0 {
			t.Errorf("expected 0 rules, got %d", waf.Rules.Count())
		}
	})

	t.Run("no-op when message case does not match", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass,msg:'test-msg'"`)
		if err := directiveSecRuleRemoveByMsg(&DirectiveOptions{WAF: waf, Opts: "TEST-MSG"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 1 {
			t.Errorf("expected 1 rule, got %d", waf.Rules.Count())
		}
	})

	t.Run("keeps rules without msg", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass,msg:'test-msg'"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1001,phase:1,log,pass"`)
		if err := directiveSecRuleRemoveByMsg(&DirectiveOptions{WAF: waf, Opts: "test-msg"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 1 {
			t.Errorf("expected 1 rule, got %d", waf.Rules.Count())
		}
		if waf.Rules.FindByID(1001) == nil {
			t.Errorf("expected rule 1001 to remain")
		}
	})
}

func TestSecRuleRemoveByTag(t *testing.T) {
	t.Run("removes matching rules", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass,tag:'test-tag'"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1001,phase:1,log,pass,tag:'test-tag'"`)
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1002,phase:1,log,pass,tag:'other-tag'"`)
		if err := directiveSecRuleRemoveByTag(&DirectiveOptions{WAF: waf, Opts: "test-tag"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 1 {
			t.Errorf("expected 1 rule, got %d", waf.Rules.Count())
		}
		if waf.Rules.FindByID(1002) == nil {
			t.Errorf("expected rule 1002 to remain")
		}
	})

	t.Run("no-op when tag case does not match", func(t *testing.T) {
		waf := corazawaf.NewWAF()
		addRule(t, waf, `REQUEST_URI "@rx attack" "id:1000,phase:1,log,pass,tag:'test-tag'"`)
		if err := directiveSecRuleRemoveByTag(&DirectiveOptions{WAF: waf, Opts: "TEST-TAG"}); err != nil {
			t.Fatal(err)
		}
		if waf.Rules.Count() != 1 {
			t.Errorf("expected 1 rule, got %d", waf.Rules.Count())
		}
	})
}

func TestSecRuleUpdateActionByID(t *testing.T) {
	waf := corazawaf.NewWAF()
	rule, err := ParseRule(RuleOptions{
		Data:         "REQUEST_URI \"^/test\" \"id:181,log\"",
		WAF:          waf,
		WithOperator: true,
	})
	if err != nil {
		t.Error(err)
	}
	if err := waf.Rules.Add(rule); err != nil {
		t.Error(err)
	}
	if waf.Rules.Count() != 1 {
		t.Error("Failed to add rule")
	}
	if err := directiveSecRuleUpdateActionByID(&DirectiveOptions{
		WAF:  waf,
		Opts: "181 \"nolog\"",
	}); err != nil {
		t.Error(err)
	}

	// A list that would move a matched rule to another phase fails before any rule is changed.
	// A phase action that names the phase the rules already have loads.
	for _, tt := range []struct {
		opts     string
		failRule string // the rule named in the error, "" when the list loads
	}{
		{`1 "phase:1,msg:'new'"`, "rule 1"},
		{`5 1 "phase:1,msg:'new'"`, "rule 1"},
		{`1-5 "phase:2,msg:'new'"`, "rule 5"},
		{`99 1 "phase:response,msg:'new'"`, "rule 1"},
		{`1 2 "phase:2,msg:'new'"`, ""},
		{`1-2 "phase:request,msg:'new'"`, ""},
		{`3-4 "phase:1,msg:'new'"`, ""}, // no rule is in range 3-4
	} {
		t.Run(tt.opts, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := NewParser(waf).FromString(`
				SecRule ARGS:a "@rx x" "id:1,phase:2,pass"
				SecRule ARGS:b "@rx x" "id:2,phase:2,pass"
				SecRule REQUEST_HEADERS:c "@rx x" "id:5,phase:1,pass"
			`); err != nil {
				t.Fatal(err)
			}
			err := directiveSecRuleUpdateActionByID(&DirectiveOptions{WAF: waf, Opts: tt.opts})
			if tt.failRule == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "the phase of a rule cannot be updated ("+tt.failRule+" ") {
				t.Errorf("want the phase error for %s, got %v", tt.failRule, err)
			}
			for _, r := range waf.Rules.GetRules() {
				wantPhase := types.PhaseRequestBody
				if r.ID_ == 5 {
					wantPhase = types.PhaseRequestHeaders
				}
				if r.Msg != nil || r.Phase_ != wantPhase {
					t.Errorf("rule %d was changed by a list that failed", r.ID_)
				}
			}
		})
	}

	// An invalid phase fails, and so does an invalid id in a list that has a phase.
	for _, opts := range []string{`1 "phase:9"`, `abc "phase:2"`, `1-abc "phase:2"`} {
		t.Run(opts, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := NewParser(waf).FromString(`SecRule ARGS:a "@rx x" "id:1,phase:2,pass"`); err != nil {
				t.Fatal(err)
			}
			if err := directiveSecRuleUpdateActionByID(&DirectiveOptions{WAF: waf, Opts: opts}); err == nil {
				t.Error("expected error")
			}
		})
	}
}

// Not a profile: the warning is logged at load, and a profile's LogContains reads only matched rules' error logs.
func TestSecRuleUpdateByIDSkipsMissingID(t *testing.T) {
	// Only rule 1 exists. A missing id, or a range that matches no rule, is skipped with a warning,
	// wherever it is in the list, and the other ids are still looked up.
	tests := []struct {
		ids      string
		warnings []string
	}{
		{"1 2 3", []string{`rule_id=2`, `rule_id=3`}},
		{"5-9 1", []string{`rule_range="5-9"`}},
		// a range that matches a rule is applied as before, without a warning
		{"1-4", nil},
	}
	for directive, arg := range map[string]string{
		"SecRuleUpdateActionById": `"pass"`,
		"SecRuleUpdateTargetById": `"!ARGS:a"`,
	} {
		for _, tt := range tests {
			t.Run(directive+" "+tt.ids, func(t *testing.T) {
				logsBuf := &bytes.Buffer{}
				waf := corazawaf.NewWAF()
				waf.Logger = debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(logsBuf)
				p := NewParser(waf)
				if err := p.FromString(`SecRule ARGS "@rx a" "id:1,phase:1,deny"`); err != nil {
					t.Fatal(err)
				}
				if err := p.FromString(directive + " " + tt.ids + " " + arg); err != nil {
					t.Fatalf("expected the missing ids to be skipped, got %v", err)
				}
				for _, w := range tt.warnings {
					if !strings.Contains(logsBuf.String(), w) {
						t.Errorf("expected a warning for %s, got %q", w, logsBuf.String())
					}
				}
				if tt.warnings == nil && strings.Contains(logsBuf.String(), "not found") {
					t.Errorf("expected no warning, got %q", logsBuf.String())
				}
			})
		}
	}
}

func TestSecRuleUpdateTargetByID(t *testing.T) {
	waf := corazawaf.NewWAF()
	rule, err := ParseRule(RuleOptions{
		Data:         "REQUEST_URI \"^/test\" \"id:181,tag:test\"",
		WAF:          waf,
		WithOperator: true,
	})
	if err != nil {
		t.Error(err)
	}
	if err := waf.Rules.Add(rule); err != nil {
		t.Error(err)
	}
	if waf.Rules.Count() != 1 {
		t.Error("Failed to add rule")
	}
	if err := directiveSecRuleUpdateTargetByID(&DirectiveOptions{
		WAF:  waf,
		Opts: "181 \"REQUEST_HEADERS\"",
	}); err != nil {
		t.Error(err)
	}

	// ModSecurity's replacement-target form is rejected at load with a plain error, quoted or not,
	// and so is a target list without its closing quote.
	for opts, want := range map[string]string{
		`181 "REQUEST_COOKIES" "ARGS"`: "replacement-target form",
		`181 REQUEST_COOKIES ARGS`:     "replacement-target form",
		`181 "ARGS:foo bar`:            "invalid target list",
	} {
		t.Run(opts, func(t *testing.T) {
			err := directiveSecRuleUpdateTargetByID(&DirectiveOptions{WAF: waf, Opts: opts})
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("expected an error containing %q, got %v", want, err)
			}
		})
	}
	if err := directiveSecRuleUpdateTargetByID(&DirectiveOptions{WAF: waf, Opts: `181 "ARGS:foo bar"`}); err != nil {
		t.Errorf("expected a closed target list with a blank to load, got %v", err)
	}

	// A target added through a plain id, a one-id range, a wider range, or several of them
	// matching the same rule, is added once: one matching argument gives one matched value.
	for _, ids := range []string{"182", "182-182", "180-189", "182 180-189", "180-189 182", "182 182", "180-189 181-185"} {
		t.Run("adds ARGS:c once through "+ids, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := NewParser(waf).FromString(`
				SecRule ARGS:a "@rx x" "id:182,phase:1,pass,log"
				SecRuleUpdateTargetById ` + ids + ` "ARGS:c"
			`); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.AddGetRequestArgument("c", "x")
			tx.ProcessRequestHeaders()
			mrs := tx.MatchedRules()
			if len(mrs) != 1 {
				t.Fatalf("expected rule 182 to match once, got %d matched rules", len(mrs))
			}
			if n := len(mrs[0].MatchedDatas()); n != 1 {
				t.Errorf("expected one matched value for ARGS:c, got %d", n)
			}
		})
	}
}

func TestInvalidBooleanForDirectives(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	if err := p.FromString("SecIgnoreRuleCompilationErrors sure"); err == nil {
		t.Error("failed to error on invalid boolean")
	}
}

func TestInvalidRulesWithIgnoredErrors(t *testing.T) {
	directives := `
	SecRule REQUEST_URI "@no_op ^/test" "id:181,tag:test"
	SecRule REQUEST_URI "@no_op ^/test" "id:200,tag:test,invalid:5"
	SecRule REQUEST_URI "@rx ^/test" "id:181,tag:repeated-id"
	`
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	if err := p.FromString("secignorerulecompilationerrors On\n" + directives); err != nil {
		t.Error(err)
	}
	waf = corazawaf.NewWAF()
	p = NewParser(waf)
	if err := p.FromString(directives); err == nil {
		t.Error("failed to error on invalid rule")
	}
	// A link of a chain dropped while errors were ignored is an error once
	// SecIgnoreRuleCompilationErrors is Off again, not a silently skipped rule.
	waf = corazawaf.NewWAF()
	p = NewParser(waf)
	if err := p.FromString(`SecIgnoreRuleCompilationErrors On
SecRule REQUEST_URI "@no_op x" "id:1,phase:1,chain"
SecIgnoreRuleCompilationErrors Off
SecRule ARGS "@rx a" "id:2,phase:2,deny"`); err == nil {
		t.Error("failed to error on a link of a dropped chain")
	}
}

func TestSecDataset(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	if err := p.FromString("" +
		"SecDataset test `\n123\n456\n`\n"); err != nil {
		t.Error(err)
	}
	ds := p.options.Datasets["test"]
	if len(ds) != 2 {
		t.Errorf("failed to add dataset, got %d records", len(ds))
	}
	if ds[0] != "123" || ds[1] != "456" {
		t.Error("failed to add dataset")
	}
}

// Not a profile: TestDirectives below calls each directive once against a fresh WAF,
// so it cannot cover a repeated directive accumulating state across calls.
func TestSecResponseBodyMimeTypeAccumulates(t *testing.T) {
	waf := corazawaf.NewWAF()
	p := NewParser(waf)
	if err := p.FromString("SecResponseBodyMimeType text/html\nSecResponseBodyMimeType text/plain\n"); err != nil {
		t.Fatal(err)
	}
	// The first directive replaces the text/plain text/html default; the second adds to it.
	if got := strings.Join(waf.ResponseBodyMimeTypes, ","); got != "text/html,text/plain" {
		t.Errorf("expected repeated directives to add up, got %q", got)
	}
	if err := p.FromString("SecResponseBodyMimeTypesClear\n"); err != nil {
		t.Fatal(err)
	}
	if len(waf.ResponseBodyMimeTypes) != 0 {
		t.Errorf("expected SecResponseBodyMimeTypesClear to empty the list, got %v", waf.ResponseBodyMimeTypes)
	}
}

var expectErrorOnDirective func(*corazawaf.WAF) bool = nil
var expectNoErrorOnDirective func(*corazawaf.WAF) bool = func(*corazawaf.WAF) bool { return true }

func TestDirectives(t *testing.T) {
	type directiveCase struct {
		opts  string
		check func(*corazawaf.WAF) bool
	}
	directiveCases := map[string][]directiveCase{
		"SecComponentSignature": {
			{"", expectErrorOnDirective},
			{"name", func(w *corazawaf.WAF) bool { return len(w.ComponentNames) == 1 }},
		},
		"SecMarker": {
			{"", expectErrorOnDirective},
			{"999", func(w *corazawaf.WAF) bool { return w.Rules.Count() == 1 }},
			{"MY_TEXT", func(w *corazawaf.WAF) bool { return w.Rules.Count() == 1 }},
		},
		"SecRuleUpdateTargetByMsg": {
			{"", expectErrorOnDirective},
			{"onlymsg", expectErrorOnDirective},
			{`"a" "b" ARGS`, expectErrorOnDirective},
			{`"my msg" "ARGS:x"`, func(w *corazawaf.WAF) bool { return w.Rules.Count() == 0 }},
		},
		"SecWebAppId": {
			{"", expectErrorOnDirective},
			{"test123", func(w *corazawaf.WAF) bool { return w.WebAppID == "test123" }},
		},
		"SecUploadKeepFiles": {
			{"", expectErrorOnDirective},
			{"Ox", expectErrorOnDirective},
			{"Off", func(w *corazawaf.WAF) bool { return w.UploadKeepFiles == types.UploadKeepFilesOff }},
		},
		"SecUploadFileMode": {
			{"", expectErrorOnDirective},
			{"888", expectErrorOnDirective},
			{"700", func(w *corazawaf.WAF) bool { return w.UploadFileMode == 0700 }},
		},
		"SecUploadFileLimit": {
			{"", expectErrorOnDirective},
			{"-1", expectErrorOnDirective},
			{"0", func(w *corazawaf.WAF) bool { return w.UploadFileLimit == 0 }},
			{"1000", func(w *corazawaf.WAF) bool { return w.UploadFileLimit == 1000 }},
		},
		"SecSensorId": {
			{"", expectErrorOnDirective},
			{"test", func(w *corazawaf.WAF) bool { return w.SensorID == "test" }},
		},
		"SecRuleEngine": {
			{"What?", expectErrorOnDirective},
			{"DetectionOnly", func(w *corazawaf.WAF) bool { return w.RuleEngine == types.RuleEngineDetectionOnly }},
			{"On", func(w *corazawaf.WAF) bool { return w.RuleEngine == types.RuleEngineOn }},
			{"Off", func(w *corazawaf.WAF) bool { return w.RuleEngine == types.RuleEngineOff }},
		},
		"SecAction": {
			{"", expectErrorOnDirective},
			{`"id:1,tag:test"`, func(w *corazawaf.WAF) bool { return w.Rules.Count() == 1 }},
		},
		"SecRuleScript": {
			{`/path/to/file.lua`, expectNoErrorOnDirective},
			{`"/path/to/file.lua" "id:1,phase:1,pass,log"`, expectNoErrorOnDirective},
			{`"/path/to/file.lua" "id:1, phase:1, pass, log, chain"`, expectErrorOnDirective},
		},
		"SecRuleRemoveByTag": {
			{"", expectErrorOnDirective},
			{"attack-sqli", expectNoErrorOnDirective},
		},
		"SecRuleRemoveByMsg": {
			{"", expectErrorOnDirective},
		},
		"SecRuleRemoveById": {
			{"", expectErrorOnDirective},
			{"a", expectErrorOnDirective},
			{"1-a", expectErrorOnDirective},
			{"a-2", expectErrorOnDirective},
			{"2-1", expectErrorOnDirective},
			{"-1", expectErrorOnDirective},
			{"-5--1", expectErrorOnDirective},
			{"5--1", expectErrorOnDirective},
			{"1", expectNoErrorOnDirective},
			{"1 2", expectNoErrorOnDirective},
			{"1 2 3-4", expectNoErrorOnDirective},
		},
		"SecRuleUpdateActionById": {
			{"", expectErrorOnDirective},
			{"a", expectErrorOnDirective},
			{"1-a", expectErrorOnDirective},
			{"a-2", expectErrorOnDirective},
			{"2-1", expectErrorOnDirective},
			{"1-a \"status:403\"", expectErrorOnDirective},
			{"a-2 \"status:403\"", expectErrorOnDirective},
			{"2-1 \"status:403\"", expectErrorOnDirective},
			{"-1 \"status:403\"", expectErrorOnDirective},
			{"1 2 3-4 \"status:403\"", expectNoErrorOnDirective},
			{"1 2 3-4 \"status:403,nolog\"", expectNoErrorOnDirective},
			// rule 1 does not exist: the id is skipped, but the action list is still checked
			{"1 \"not_a_real_action\"", expectErrorOnDirective},
			{"1 \"status:abc\"", expectErrorOnDirective},
			{"1-1 \"not_a_real_action\"", expectErrorOnDirective},
			// no rule is in range 3-4: the range is skipped, but the action list is still checked
			{"3-4 \"status:403\"", expectNoErrorOnDirective},
			{"3-4 \"status:abc\"", expectErrorOnDirective},
			// a malformed token after a skipped id still fails
			{"1 abc \"status:403\"", expectErrorOnDirective},
			{"1 5-3 \"status:403\"", expectErrorOnDirective},
			{"1 -5 \"status:403\"", expectErrorOnDirective},
			// the id of a rule cannot be updated
			{"1 2 \"id:3\"", expectErrorOnDirective},
			{"1-2 \"nolog,id:3\"", expectErrorOnDirective},
		},
		"SecRuleUpdateTargetById": {
			{"", expectErrorOnDirective},
			{"a", expectErrorOnDirective},
			{"1-a", expectErrorOnDirective},
			{"a-2", expectErrorOnDirective},
			{"2-1", expectErrorOnDirective},
			{"1-a \"ARGS:wp_post\"", expectErrorOnDirective},
			{"a-2 \"ARGS:wp_post\"", expectErrorOnDirective},
			{"2-1 \"ARGS:wp_post\"", expectErrorOnDirective},
			{"-1 \"ARGS:wp_post\"", expectErrorOnDirective},
			{"-5--1 \"ARGS:wp_post\"", expectErrorOnDirective},
			{"5--1 \"ARGS:wp_post\"", expectErrorOnDirective},
			// Variables has also to be provided to the directive
			{"1", expectErrorOnDirective},
			{"1 \"ARGS:wp_post\"", expectNoErrorOnDirective},
			{"7-7 \"ARGS:wp_post\"", expectNoErrorOnDirective},
			{"1 2 \"ARGS:wp_post\"", expectNoErrorOnDirective},
			// rule 1 does not exist: the id is skipped, but the target list is still checked
			{"1 \"NOT_A_VARIABLE\"", expectErrorOnDirective},
			{"1 \"ARGS:/(/\"", expectErrorOnDirective},
			{"1-1 \"NOT_A_VARIABLE\"", expectErrorOnDirective},
			// no rule is in range 3-4: the range is skipped, but the target list is still checked
			{"3-4 \"ARGS:wp_post\"", expectNoErrorOnDirective},
			{"3-4 \"NOT_A_VARIABLE\"", expectErrorOnDirective},
			{"1 'ARGS:wp_post'", expectNoErrorOnDirective},
			// a quoted target list is one argument, blanks inside it included; a second target argument is rejected
			{"1 \"ARGS:wp_post|REQUEST_HEADERS:/user agent/\"", expectNoErrorOnDirective},
			{"1002 \"REQUEST_COOKIES\" \"ARGS\"", expectErrorOnDirective},
			// a target list without its closing quote fails, for a missing id and for a range that matches no rule
			{"1 \"ARGS:foo bar\"", expectNoErrorOnDirective},
			{"1 \"ARGS:foo bar", expectErrorOnDirective},
			{"1 \"ARGS:foo", expectErrorOnDirective},
			{"3-4 \"ARGS:foo bar", expectErrorOnDirective},
			{"1 2 3-4 \"ARGS:wp_post\"", expectNoErrorOnDirective},
			{"1 \"REQUEST_BODY|ARGS:wp_post\"", expectNoErrorOnDirective},
			{"1 2 3-4 \"ARGS:wp_post|RESPONSE_HEADERS\"", expectNoErrorOnDirective},
		},
		"SecRuleUpdateTargetByTag": {
			{"", expectErrorOnDirective},
			{"a", expectErrorOnDirective},
			{"tag-1 \"ARGS:wp_post\"", expectNoErrorOnDirective},
			{"tag-1 tag-2 \"ARGS:wp_post\"", expectErrorOnDirective}, // Multiple tags in line is not supported
			{"tag-2 \"ARGS:wp_post|RESPONSE_HEADERS|!REQUEST_BODY\"", expectNoErrorOnDirective},
		},
		"SecResponseBodyMimeTypesClear": {
			{"", func(w *corazawaf.WAF) bool { return len(w.ResponseBodyMimeTypes) == 0 }},
			{"x", expectErrorOnDirective},
		},
		"SecResponseBodyMimeType": {
			{"", expectErrorOnDirective},
			// The first directive replaces the text/plain text/html default.
			{"text/html", func(w *corazawaf.WAF) bool {
				n := len(w.ResponseBodyMimeTypes)
				return n > 0 && w.ResponseBodyMimeTypes[n-1] == "text/html"
			}},
			{`"text/plain" 'text/html'`, func(w *corazawaf.WAF) bool {
				return strings.Join(w.ResponseBodyMimeTypes, ",") == "text/plain,text/html"
			}},
			{"text/plain\ttext/html", func(w *corazawaf.WAF) bool {
				return strings.Join(w.ResponseBodyMimeTypes, ",") == "text/plain,text/html"
			}},
		},
		"SecServerSignature": {
			{"", expectErrorOnDirective},
			{`"Microsoft-IIS/6.0"`, func(w *corazawaf.WAF) bool { return w.ServerSignature == "Microsoft-IIS/6.0" }},
		},
		"SecRequestBodyLimit": {
			{"", expectErrorOnDirective},
			{"x", expectErrorOnDirective},
			{"123", func(w *corazawaf.WAF) bool { return w.RequestBodyLimit == 123 }},
		},
		"SecResponseBodyLimit": {
			{"", expectErrorOnDirective},
			{"y", expectErrorOnDirective},
			{"123", func(w *corazawaf.WAF) bool { return w.ResponseBodyLimit == 123 }},
		},
		"SecRequestBodyInMemoryLimit": {
			{"", expectErrorOnDirective},
			{"z", expectErrorOnDirective},
			{"123", func(w *corazawaf.WAF) bool { return *(w.RequestBodyInMemoryLimit()) == 123 }},
		},
		"SecRequestBodyLimitAction": {
			{"", expectErrorOnDirective},
			{"What?", expectErrorOnDirective},
			{"Reject", func(w *corazawaf.WAF) bool { return w.RequestBodyLimitAction == types.BodyLimitActionReject }},
			{"ProcessPartial", func(w *corazawaf.WAF) bool { return w.RequestBodyLimitAction == types.BodyLimitActionProcessPartial }},
		},
		"SecRequestBodyAccess": {
			{"", expectErrorOnDirective},
			{"What?", expectErrorOnDirective},
			{"On", func(w *corazawaf.WAF) bool { return w.RequestBodyAccess }},
			{"Off", func(w *corazawaf.WAF) bool { return !w.RequestBodyAccess }},
		},
		"SecResponseBodyLimitAction": {
			{"", expectErrorOnDirective},
			{"What?", expectErrorOnDirective},
			{"Reject", func(w *corazawaf.WAF) bool { return w.ResponseBodyLimitAction == types.BodyLimitActionReject }},
			{"ProcessPartial", func(w *corazawaf.WAF) bool { return w.ResponseBodyLimitAction == types.BodyLimitActionProcessPartial }},
		},
		"SecResponseBodyAccess": {
			{"", expectErrorOnDirective},
			{"What?", expectErrorOnDirective},
			{"On", func(w *corazawaf.WAF) bool { return w.ResponseBodyAccess }},
			{"Off", func(w *corazawaf.WAF) bool { return !w.ResponseBodyAccess }},
		},
		"SecResponseBodyJsonDepthLimit": {
			{"", expectErrorOnDirective},
			{"x", expectErrorOnDirective},
			{"0", expectErrorOnDirective},
			{"-1", expectErrorOnDirective},
			{"1024", func(w *corazawaf.WAF) bool { return w.ResponseBodyJsonDepthLimit == 1024 }},
		},
		"SecRemoteRulesFailAction": {
			{"", expectErrorOnDirective},
			{"What?", expectErrorOnDirective},
			{"Abort", func(w *corazawaf.WAF) bool { return w.AbortOnRemoteRulesFail }},
		},
		"SecDefaultAction": {
			{"", expectErrorOnDirective},
		},
		"SecAuditLog": {
			{"", expectErrorOnDirective},
		},
		"SecArgumentsLimit": {
			{"", expectErrorOnDirective},
			{"0", expectErrorOnDirective},
			{"10", func(waf *corazawaf.WAF) bool { return waf.ArgumentLimit == 10 }},
			// according to modsec docs SecArgumentsLimit 1000
			{"1000", func(waf *corazawaf.WAF) bool { return waf.ArgumentLimit == 1000 }},
		},
	}
	if environment.HasAccessToFS {
		directiveCases["SecUploadDir"] = []directiveCase{
			{"", expectErrorOnDirective},
			{"/tmp-non-existing", expectErrorOnDirective},
			{os.TempDir(), func(w *corazawaf.WAF) bool { return w.UploadDir == os.TempDir() }},
		}
		directiveCases["SecUploadKeepFiles"] = append(directiveCases["SecUploadKeepFiles"],
			directiveCase{"On", func(w *corazawaf.WAF) bool { return w.UploadKeepFiles == types.UploadKeepFilesOn }},
			directiveCase{"RelevantOnly", func(w *corazawaf.WAF) bool { return w.UploadKeepFiles == types.UploadKeepFilesRelevantOnly }},
		)
	}

	for name, dCases := range directiveCases {
		t.Run(name, func(t *testing.T) {
			for _, tCase := range dCases {
				d := directivesMap[strings.ToLower(name)]

				t.Run(tCase.opts, func(t *testing.T) {
					waf := corazawaf.NewWAF()

					err := d(&DirectiveOptions{
						Opts: tCase.opts,
						WAF:  waf,
					})

					if tCase.check == nil {
						if err == nil {
							t.Error("expected error")
						}
					} else {
						if err != nil {
							t.Errorf("unexpected error: %s", err.Error())
						}

						if !tCase.check(waf) {
							t.Errorf("check failed")
						}
					}
				})
			}
		})
	}
}
