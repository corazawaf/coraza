// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func envValue(tx *corazawaf.Transaction, key string) string {
	if v := tx.Variables().Env().Get(key); len(v) > 0 {
		return v[0]
	}
	return "<missing>"
}

func evalSetenv(t *testing.T, tx *corazawaf.Transaction, data string) {
	t.Helper()
	a := setenv()
	if err := a.Init(&md{}, data); err != nil {
		t.Fatal(err)
	}
	a.Evaluate(&md{}, tx)
}

// A setenv that appends to its own variable must not copy the whole value every time.
// It is measured in bytes allocated, not wall time, so -race and slow runners do not matter:
// copying the value on every append allocates about 15 GB here, appending in place a few MB.
func TestSetenvSelfAppendCost(t *testing.T) {
	const n = 40000
	tx := corazawaf.NewWAF().NewTransaction()
	evalSetenv(t, tx, "ZZ_APPEND_COST=a")
	app := setenv()
	if err := app.Init(&md{}, "ZZ_APPEND_COST=%{ENV.ZZ_APPEND_COST}<REQUEST_COOKIES:a>"); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < n; i++ {
		app.Evaluate(&md{}, tx)
	}
	runtime.ReadMemStats(&after)
	if b := after.TotalAlloc - before.TotalAlloc; b > 256<<20 {
		t.Errorf("%d appends allocated %d MiB", n, b>>20)
	}
	if got, want := envValue(tx, "ZZ_APPEND_COST"), "a"+strings.Repeat("<REQUEST_COOKIES:a>", n); got != want {
		t.Errorf("value differs from the plain concatenation (len %d, want %d)", len(got), len(want))
	}
}

// The value is kept per transaction, not exported to the whole process.
func TestSetenvNotExportedToProcess(t *testing.T) {
	tx := corazawaf.NewWAF().NewTransaction()
	evalSetenv(t, tx, "ZZ_NOT_EXPORTED=1")
	if v, ok := os.LookupEnv("ZZ_NOT_EXPORTED"); ok {
		t.Errorf("process environment holds %q", v)
	}
	if got := envValue(tx, "ZZ_NOT_EXPORTED"); got != "1" {
		t.Errorf("ENV holds %q", got)
	}
}

// Each append gives the same value as expanding the whole macro.
func TestSetenvSelfAppendSameValue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps []string
		want  string
	}{
		{"plain", []string{"x=a", "x=%{env.x}b", "x=%{env.x}c"}, "abc"},
		{"upper case name", []string{"x=a", "X=%{ENV.X}b", "x=%{ENV.x}c"}, "abc"},
		{"rest has a macro", []string{"x=a", "y=1", "x=%{env.x}-%{env.y}", "x=%{env.x}-%{env.y}"}, "a-1-1"},
		{"rest reads itself", []string{"x=a", "x=%{env.x}%{env.x}", "x=%{env.x}%{env.x}"}, "aaaa"},
		{"overwrite in between", []string{"x=a", "x=%{env.x}b", "x=z", "x=%{env.x}c"}, "zc"},
		{"missing variable", []string{"y=1", "x=%{env.x}c"}, "c"},
		{"not at the start", []string{"x=a", "x=b%{env.x}"}, "ba"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := corazawaf.NewWAF().NewTransaction()
			for _, d := range tc.steps {
				evalSetenv(t, tx, d)
			}
			if got := envValue(tx, "x"); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
