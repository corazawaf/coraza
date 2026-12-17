// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"testing"
	"time"

	coraza "github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// TIME_EPOCH must move forward between phases of one transaction.
func TestTimeVariablesFollowPhases(t *testing.T) {
	waf := coraza.NewWAF()
	err := NewParser(waf).FromString(`
SecRuleEngine On
SecRequestBodyAccess On
SecAction "id:10,phase:1,nolog,pass,setvar:tx.deadline=%{TIME_EPOCH}"
SecRule TIME_EPOCH "@gt %{tx.deadline}" "id:11,phase:2,deny,status:408"
`)
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessURI("/", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
	tx.ProcessRequestHeaders()

	time.Sleep(1200 * time.Millisecond)

	if _, _, err := tx.WriteRequestBody([]byte("a=b")); err != nil {
		t.Fatal(err)
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		t.Fatal(err)
	}
	if it == nil || it.RuleID != 11 {
		t.Errorf("rule 11 did not match after the wait, got %v", it)
	}
}
