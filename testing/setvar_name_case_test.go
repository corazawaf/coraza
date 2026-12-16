// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package testing

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/seclang"
)

// setvar must keep the spelling of the variable name it was given: MATCHED_VAR_NAME
// and MATCHED_VARS_NAMES report it, and lookups stay case-insensitive.
func TestSetvarKeepsVariableNameCase(t *testing.T) {
	tests := []struct {
		name     string
		rules    string
		wantDeny bool
	}{
		{
			"matched var name keeps the spelling of the name",
			`SecRule ARGS_NAMES "@rx ^userId$" "id:1,phase:2,pass,nolog,setvar:'tx.paramcounter_%{MATCHED_VAR_NAME}=+1'"
			 SecRule TX:/^paramcounter_/ "@ge 1" "id:2,phase:2,deny,status:403,chain"
			   SecRule MATCHED_VARS_NAMES "@rx TX:paramcounter_ARGS(_GET)?_NAMES:userId"`,
			true,
		},
		{
			"matched var name of a plain name keeps its capitals",
			`SecAction "id:1,phase:2,pass,nolog,setvar:tx.MixedCase=1"
			 SecRule TX:/^mixedcase$/ "@eq 1" "id:2,phase:2,deny,status:403,chain"
			   SecRule MATCHED_VAR_NAME "@streq TX:MixedCase"`,
			true,
		},
		{
			"lookup is still case-insensitive",
			`SecAction "id:1,phase:2,pass,nolog,setvar:tx.MixedCase=1"
			 SecRule TX:mixedcase "@eq 1" "id:2,phase:2,deny,status:403"`,
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := seclang.NewParser(waf).FromString("SecRuleEngine On\n" + tt.rules); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessConnection("127.0.0.1", 1234, "127.0.0.1", 80)
			tx.ProcessURI("/transfer?userId=1&userId=2", "GET", "HTTP/1.1")
			tx.AddGetRequestArgument("userId", "1")
			tx.ProcessRequestHeaders()
			it, err := tx.ProcessRequestBody()
			if err != nil {
				t.Fatal(err)
			}
			if have := it != nil; have != tt.wantDeny {
				t.Errorf("denied = %v, want %v (interruption %+v)", have, tt.wantDeny, it)
			}
		})
	}
}
