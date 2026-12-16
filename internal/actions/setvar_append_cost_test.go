// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func txValue(tx *corazawaf.Transaction, key string) string {
	if v := tx.Variables().TX().Get(key); len(v) > 0 {
		return v[0]
	}
	return "<missing>"
}

// A setvar that appends to its own variable must not copy the whole value every time.
func TestSetvarSelfAppendCost(t *testing.T) {
	const n = 70000
	tx := corazawaf.NewWAF().NewTransaction()
	first := setvar()
	if err := first.Init(&md{}, "tx.x=a"); err != nil {
		t.Fatal(err)
	}
	app := setvar()
	if err := app.Init(&md{}, "tx.x=%{tx.x}<REQUEST_COOKIES:a>"); err != nil {
		t.Fatal(err)
	}
	first.Evaluate(&md{}, tx)
	start := time.Now()
	for i := 0; i < n; i++ {
		app.Evaluate(&md{}, tx)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("%d appends took %v", n, d)
	}
	if got, want := txValue(tx, "x"), "a"+strings.Repeat("<REQUEST_COOKIES:a>", n); got != want {
		t.Errorf("value differs from the plain concatenation (len %d, want %d)", len(got), len(want))
	}
}

// Each append gives the same value as expanding the whole macro.
func TestSetvarSelfAppendSameValue(t *testing.T) {
	for _, tc := range []struct {
		name, start string
		steps       []string
		want        string
	}{
		{"plain", "tx.x=a", []string{"tx.x=%{tx.x}b", "tx.x=%{tx.x}c"}, "abc"},
		{"upper case name", "tx.x=a", []string{"TX.X=%{tx.x}b", "tx.x=%{TX.X}c"}, "abc"},
		{"rest has a macro", "tx.x=a", []string{"tx.y=1", "tx.x=%{tx.x}-%{tx.y}", "tx.x=%{tx.x}-%{tx.y}"}, "a-1-1"},
		{"rest reads itself", "tx.x=a", []string{"tx.x=%{tx.x}%{tx.x}", "tx.x=%{tx.x}%{tx.x}"}, "aaaa"},
		{"overwrite in between", "tx.x=a", []string{"tx.x=%{tx.x}b", "tx.x=z", "tx.x=%{tx.x}c"}, "zc"},
		{"missing variable", "tx.y=1", []string{"tx.x=%{tx.x}c"}, "c"},
		{"numeric start", "tx.x=-5", []string{"tx.x=%{tx.x}0"}, "-50"},
		{"plus start", "tx.x=+5", []string{"tx.x=%{tx.x}1"}, "51"},
		{"digits", "tx.x=5", []string{"tx.x=%{tx.x}0", "tx.x=%{tx.x}0"}, "500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := corazawaf.NewWAF().NewTransaction()
			for _, d := range append([]string{tc.start}, tc.steps...) {
				a := setvar()
				if err := a.Init(&md{}, d); err != nil {
					t.Fatal(err)
				}
				a.Evaluate(&md{}, tx)
			}
			if got := txValue(tx, "x"); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
