// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"strings"
	"testing"
	"time"
)

// A bulk array under maximum nesting must be flattened in one pass, not
// rescanned once per enclosing object. The cost is compared with the same
// array under one object, so a slow runner (-race, coverage) does not fail it.
func TestReadJSONBulkUnderDeepNestingCost(t *testing.T) {
	const entries = 150000
	flatten := func(depth int) time.Duration {
		body := strings.Repeat(`{"a":`, depth) + "[" + strings.Repeat("[],", entries) + "[]]" + strings.Repeat("}", depth)
		start := time.Now()
		res, _, err := readJSON(body, 1024, 0)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if got := res["json"+strings.Repeat(".a", depth)]; len(got) != 1 || got[0] != "150001" {
			t.Errorf("depth %d: array length entry = %v, want [150001]", depth, got)
		}
		return elapsed
	}
	shallow, deep := flatten(1), flatten(1000)
	if deep > 10*shallow {
		t.Errorf("flattening under 1000 objects took %v, under 1 object %v: want under 10x", deep, shallow)
	}
}
