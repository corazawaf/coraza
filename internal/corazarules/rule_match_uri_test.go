// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazarules

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/variables"
	"github.com/corazawaf/coraza/v3/types"
)

func uriRule(uri string) *MatchedRule {
	return &MatchedRule{
		Rule_: &RuleMetadata{ID_: 1234},
		URI_:  uri,
		MatchedDatas_: []types.MatchData{
			&MatchData{Variable_: variables.RequestURI, Key_: "REQUEST_URI", Value_: "/"},
		},
	}
}

func TestLogsCutLongURI(t *testing.T) {
	short := uriRule("/?a=1")
	long := uriRule("/?" + strings.Repeat("\u0080", 500000))
	for name, f := range map[string]func(*MatchedRule) string{
		"ErrorLog": func(m *MatchedRule) string { return m.ErrorLog() },
		"AuditLog": func(m *MatchedRule) string { return m.AuditLog() },
	} {
		s, l := f(short), f(long)
		// The cut URI is at most 280 bytes, written with %q (six bytes per U+0080).
		if len(l) > len(s)+280*6 {
			t.Errorf("%s with a 1 MB URI is %d bytes, short URI %d", name, len(l), len(s))
		}
	}
	if got := short.ErrorLog(); !strings.Contains(got, `[uri "/?a=1"]`) {
		t.Errorf("short URI changed: %s", got)
	}
	exact := uriRule(strings.Repeat("u", 280))
	if !strings.Contains(exact.ErrorLog(), `[uri "`+strings.Repeat("u", 280)+`"]`) {
		t.Errorf("a 280 byte URI must be kept whole")
	}
	if !strings.Contains(uriRule(strings.Repeat("u", 281)).ErrorLog(), `[uri "`+strings.Repeat("u", 280)+`"]`) {
		t.Errorf("a 281 byte URI must be cut to 280")
	}
}
