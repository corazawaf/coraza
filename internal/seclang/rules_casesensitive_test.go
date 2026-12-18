// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.case_sensitive_args_keys

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestCaseSensitiveRuleMatchRegex(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := NewParser(waf)
	err := parser.FromString(`
		SecRuleEngine On
		SecRule ARGS:/^Key/ "@streq my-value" "id:1028,phase:1,deny,status:403,msg:'ARGS:key matched.'"
	`)
	if err != nil {
		t.Error(err.Error())
	}
	tx := waf.NewTransaction()
	tx.ProcessURI("https://asdf.com/index.php?t1=aaa&T1=zzz&t2=bbb&t3=ccc&Keyless=my-value&a=test&jsessionid=74B0CB414BD77D17B5680A6386EF1666", "GET", "HTTP/1.1")
	tx.ProcessConnection("127.0.0.1", 0, "", 0)
	tx.ProcessRequestHeaders()
	if len(tx.MatchedRules()) != 1 {
		t.Errorf("failed to match rules with %d", len(tx.MatchedRules()))
	}
	if tx.Interruption() == nil {
		t.Fatal("failed to interrupt transaction")
	}
}

func TestCaseSensitiveArguments(t *testing.T) {
	waf := corazawaf.NewWAF()
	rules := `SecRule ARGS:Test1 "Xyz" "id:3, phase:2, log, deny"`
	parser := NewParser(waf)

	err := parser.FromString(rules)
	if err != nil {
		t.Error()
		return
	}

	tx := waf.NewTransaction()
	tx.ProcessRequestHeaders()
	tx.AddPostRequestArgument("Test1", "Xyz")
	it, err := tx.ProcessRequestBody()
	if err != nil {
		t.Error(err)
	}
	if it == nil {
		t.Errorf("failed to test arguments value match: Same case argument name, %+v\n", tx.MatchedRules())
	}

	tx = waf.NewTransaction()
	tx.ProcessRequestHeaders()
	tx.AddPostRequestArgument("TEST1", "Xyz")
	it, err = tx.ProcessRequestBody()
	if err != nil {
		t.Error(err)
	}
	if it != nil {
		t.Errorf("failed to test arguments value match: argument is matching a different case, %+v\n", tx.MatchedRules())
	}

	tx = waf.NewTransaction()
	tx.ProcessRequestHeaders()
	tx.AddPostRequestArgument("Test1", "XYZ")
	it, err = tx.ProcessRequestBody()
	if err != nil {
		t.Error(err)
	}
	if it != nil {
		t.Errorf("failed to test arguments value match: argument is matching a different case, %+v\n", tx.MatchedRules())
	}
}

func TestCaseSensitiveURIQueryParam(t *testing.T) {
	waf := corazawaf.NewWAF()
	rules := `SecRule ARGS:Test1 "@contains SQLI" "id:3, phase:2, log, pass"`
	parser := NewParser(waf)

	err := parser.FromString(rules)
	if err != nil {
		t.Error()
		return
	}

	tx := waf.NewTransaction()
	tx.ProcessURI("/url?Test1='SQLI", "POST", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	_, err = tx.ProcessRequestBody()
	if err != nil {
		t.Error(err)
	}

	if len(tx.MatchedRules()) == 1 {
		if len(tx.MatchedRules()[0].MatchedDatas()) != 1 {
			t.Errorf("failed to test uri query param. Found matches: %d, %+v\n",
				len(tx.MatchedRules()[0].MatchedDatas()), tx.MatchedRules())
		}
		if !isMatchData(tx.MatchedRules()[0].MatchedDatas(), "Test1") {
			t.Error("Key did not match: Test1 !=", tx.MatchedRules()[0])
		}
	} else {
		t.Errorf("failed to test uri query param: Same case arg name: %d, %+v\n",
			len(tx.MatchedRules()), tx.MatchedRules())
	}

	tx = waf.NewTransaction()
	tx.ProcessURI("/test?test1='SQLI&Test1='SQLI&TEST1='SQLI", "POST", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	_, err = tx.ProcessRequestBody()
	if err != nil {
		t.Error(err)
	}

	if len(tx.MatchedRules()) == 1 {
		if len(tx.MatchedRules()[0].MatchedDatas()) != 1 {
			t.Errorf("failed to test uri query param. Found matches: %d, %+v\n",
				len(tx.MatchedRules()[0].MatchedDatas()), tx.MatchedRules())
		}
		if !isMatchData(tx.MatchedRules()[0].MatchedDatas(), "Test1") {
			t.Error("Key did not match: Test1 !=", tx.MatchedRules()[0])
		}
	} else {
		t.Errorf("failed to test qparam pollution: Multiple arg different case: %d, %+v\n",
			len(tx.MatchedRules()), tx.MatchedRules())
	}
}

// Not a profile row: it needs the case-sensitive args build tag.
func TestCaseSensitiveArgumentExceptions(t *testing.T) {
	forms := map[string]string{
		"inline":        `SecRule ARGS|!ARGS:Password "@rx attack" "id:1,phase:2,deny,status:403"`,
		"update target": `SecRule ARGS "@rx attack" "id:1,phase:2,deny,status:403"` + "\n" + `SecRuleUpdateTargetById 1 "!ARGS:Password"`,
		// The ctl comes first so multiphase evaluation, which runs rule 1 on ARGS_GET in phase 1, sees it.
		"ctl":          `SecAction "id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetById=1;ARGS:Password"` + "\n" + `SecRule ARGS "@rx attack" "id:1,phase:2,deny,status:403"`,
		"inline regex": `SecRule ARGS|!ARGS:/^Password$/ "@rx attack" "id:1,phase:2,deny,status:403"`,
		"ctl regex":    `SecAction "id:2,phase:1,pass,nolog,ctl:ruleRemoveTargetById=1;ARGS:/^Password$/"` + "\n" + `SecRule ARGS "@rx attack" "id:1,phase:2,deny,status:403"`,
	}
	for name, rules := range forms {
		t.Run(name, func(t *testing.T) {
			for uri, wantDeny := range map[string]bool{
				"/login?Password=attack": false,
				"/login?password=attack": true,
				"/login?other=attack":    true,
			} {
				waf := corazawaf.NewWAF()
				if err := NewParser(waf).FromString("SecRuleEngine On\n" + rules); err != nil {
					t.Fatal(err)
				}
				tx := waf.NewTransaction()
				tx.ProcessURI(uri, "GET", "HTTP/1.1")
				tx.ProcessRequestHeaders()
				if _, err := tx.ProcessRequestBody(); err != nil {
					t.Fatal(err)
				}
				if got := tx.Interruption() != nil; got != wantDeny {
					t.Errorf("%s: interrupted=%v, want %v", uri, got, wantDeny)
				}
			}
		})
	}
}
