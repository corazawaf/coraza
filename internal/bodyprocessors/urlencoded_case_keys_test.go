// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/bodyprocessors"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// Keys that differ only by case must not overwrite each other's values.
func TestURLEncodedCaseVariantKeysKeepEveryValue(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{"payload then decoy", "username=evil&Username=x", []string{"evil", "x"}},
		{"decoy then payload", "Username=x&username=evil", []string{"x", "evil"}},
		{"three spellings", "a=1&A=2&a=3", []string{"1", "2", "3"}},
		{"unrelated keys", "a=1&b=2", []string{"1", "2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bp, err := bodyprocessors.GetBodyProcessor("urlencoded")
			if err != nil {
				t.Fatal(err)
			}
			v := corazawaf.NewTransactionVariables()
			if err := bp.ProcessRequest(strings.NewReader(tc.body), v, plugintypes.BodyProcessorOptions{ArgumentLimit: 1000}); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, m := range v.ArgsPost().FindAll() {
				got = append(got, m.Value())
			}
			if len(got) != len(tc.want) {
				t.Fatalf("values: got %v, want %v", got, tc.want)
			}
			seen := map[string]int{}
			for _, g := range got {
				seen[g]++
			}
			for _, w := range tc.want {
				if seen[w] == 0 {
					t.Errorf("value %q missing from %v", w, got)
				}
			}
		})
	}
}
