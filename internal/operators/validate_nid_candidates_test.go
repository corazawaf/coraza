// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"reflect"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestValidateNidCandidates(t *testing.T) {
	const bad, good = "000-00-0000", "457-55-5462"
	rep := func(s string, n int) string { return strings.TrimSpace(strings.Repeat(s+" ", n)) }
	tests := []struct {
		name  string
		input string
		want  bool
		tx    []string // TX.0, TX.1, ... after the match
	}{
		{"valid only", good, true, []string{good}},
		{"none valid", rep(bad, 12), false, nil},
		{"valid after 9 invalid", rep(bad, 9) + " " + good, true, []string{good}},
		{"valid after 10 invalid", rep(bad, 10) + " " + good, true, []string{good}},
		{"valid after 50 invalid", rep(bad, 50) + " " + good, true, []string{good}},
		{"first valid is TX.0", bad + " " + good + " " + bad + " " + good, true, []string{good}},
		{"only the first valid is captured", rep(good, 12), true, []string{good}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			op, err := newValidateNID(plugintypes.OperatorOptions{Arguments: `us \d{3}-\d{2}-\d{4}`})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			tx.Capture = true
			if got := op.Evaluate(tx, tc.input); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			var got []string
			for i := 0; i < 11; i++ {
				v := tx.Variables().TX().Get(string(rune('0' + i)))
				if i == 10 {
					v = tx.Variables().TX().Get("10")
				}
				if len(v) == 0 || v[0] == "" {
					break
				}
				got = append(got, v[0])
			}
			if !reflect.DeepEqual(got, tc.tx) {
				t.Errorf("captures %v, want %v", got, tc.tx)
			}
		})
	}
}
