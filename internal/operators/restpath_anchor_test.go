// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRestPathMatchesFromTheStart(t *testing.T) {
	rp, err := newRESTPath(plugintypes.OperatorOptions{Arguments: "/some-random/url/{id}"})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"/some-random/url/123":                         true,
		"/some-random/url/123?q=test":                  true,
		"/some-random/url/456/test":                    true,
		"http://example.com/some-random/url/123":       true,
		"https://example.com:8080/some-random/url/1?a": true,
		"/other?q=/some-random/url/123":                false,
		"/other/some-random/url/123":                   false,
		"/x?u=http://h/some-random/url/123":            false,
		"//some-random/url/123":                        false,
		"javascript:/some-random/url/123":              false,
	} {
		tx := corazawaf.NewWAF().NewTransaction()
		if got := rp.Evaluate(tx, path); got != want {
			t.Errorf("%s: got %v, want %v", path, got, want)
		}
	}
}
