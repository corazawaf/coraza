// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMatchedRuleTextIsBounded(t *testing.T) {
	waf := corazawaf.NewWAF()
	err := NewParser(waf).FromString(`
		SecRuleEngine DetectionOnly
		SecRule ARGS "@rx ." "id:1,phase:1,pass,msg:'m %{MATCHED_VAR}',logdata:'d %{MATCHED_VAR}'"
		SecRule ARGS "@rx ." "id:2,phase:1,pass,logdata:'%{MATCHED_VAR_NAME}: %{MATCHED_VAR}'"
		SecRule ARGS "@rx ." "id:3,phase:1,pass,chain,logdata:'%{MATCHED_VAR}'"
			SecRule ARGS "@rx ." "t:lowercase"
		SecRule ARGS "@rx ." "id:4,phase:1,pass,multiMatch,logdata:'%{MATCHED_VAR}'"
	`)
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("Ab", 2<<20) // 4 MiB
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("a", payload)

	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	tx.ProcessRequestHeaders()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	mrs := tx.MatchedRules()
	if len(mrs) != 4 {
		t.Fatalf("got %d matched rules", len(mrs))
	}
	for _, mr := range mrs {
		if len(mr.Data()) > 280 || len(mr.Message()) > 280 {
			t.Errorf("rule %d keeps %d bytes of data and %d of message", mr.Rule().ID(), len(mr.Data()), len(mr.Message()))
		}
		for _, md := range mr.MatchedDatas() {
			if len(md.Data()) > 280 || len(md.Message()) > 280 {
				t.Errorf("rule %d match keeps %d bytes of data and %d of message", mr.Rule().ID(), len(md.Data()), len(md.Message()))
			}
		}
	}
	if d := mrs[0].Data(); !strings.HasPrefix(d, "d AbAbAb") {
		t.Errorf("data does not start with the matched value: %q", d)
	}
	// One 4 MiB value per kept copy would add 5 x 4 MiB or more.
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 8<<20 {
		t.Errorf("heap grew by %d bytes while matched rules are alive", grew)
	}
	runtime.KeepAlive(tx)
}
