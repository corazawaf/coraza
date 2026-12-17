// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf_test

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestRuleRegexVariableKeyPCRESpaceClasses(t *testing.T) {
	t.Run("variable key regex matches vertical tab", func(t *testing.T) {
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
			SecRuleEngine On
			SecRule ARGS:/^a\sb$/ "@rx x" "id:1,phase:1,deny,status:403"
		`))
		if err != nil {
			t.Fatal(err)
		}
		for _, uri := range []string{"/?a%20b=x", "/?a%0bb=x"} {
			tx := waf.NewTransaction()
			tx.ProcessURI(uri, "GET", "HTTP/1.1")
			it := tx.ProcessRequestHeaders()
			if it == nil || it.Status != 403 {
				t.Errorf("URI %q: got interruption %v, want 403", uri, it)
			}
			_ = tx.Close()
		}
	})

	t.Run("variable negation regex matches vertical tab", func(t *testing.T) {
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
			SecRuleEngine On
			SecRule ARGS|!ARGS:/^a\sb$/ "@rx x" "id:2,phase:1,deny,status:403"
		`))
		if err != nil {
			t.Fatal(err)
		}
		for _, uri := range []string{"/?a%20b=x", "/?a%0bb=x"} {
			tx := waf.NewTransaction()
			tx.ProcessURI(uri, "GET", "HTTP/1.1")
			if it := tx.ProcessRequestHeaders(); it != nil {
				t.Errorf("URI %q: expected exclusion, got interruption %v", uri, it)
			}
			_ = tx.Close()
		}
	})

	t.Run("ctl ruleRemoveTargetById regex matches vertical tab", func(t *testing.T) {
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
			SecRuleEngine On
			SecAction "id:10,phase:1,pass,nolog,ctl:ruleRemoveTargetById=11;ARGS:/^a\sb$/"
			SecRule ARGS "@rx x" "id:11,phase:1,deny,status:403"
		`))
		if err != nil {
			t.Fatal(err)
		}
		tx := waf.NewTransaction()
		tx.ProcessURI("/?a%0bb=x", "GET", "HTTP/1.1")
		if it := tx.ProcessRequestHeaders(); it != nil {
			t.Errorf("expected ctl removal for vertical tab arg name, got interruption %v", it)
		}
		_ = tx.Close()
	})

	t.Run("rx vertical space matches CRLF", func(t *testing.T) {
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
			SecRuleEngine On
			SecRule ARGS:v "@rx a\v+b" "id:3,phase:1,deny,status:403"
		`))
		if err != nil {
			t.Fatal(err)
		}
		tx := waf.NewTransaction()
		tx.ProcessURI("/?v=a%0d%0ab", "GET", "HTTP/1.1")
		it := tx.ProcessRequestHeaders()
		if it == nil || it.Status != 403 {
			t.Errorf("expected 403 for a%%0d%%0ab, got %v", it)
		}
		_ = tx.Close()
	})
}
