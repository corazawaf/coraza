// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"runtime"
	"strings"
	"testing"
)

// A full key buffer must not be recopied for every small container.
func TestReadJSONKeyBufferGrowthShared(t *testing.T) {
	name := strings.Repeat("k", 1<<16-len("json.")-1)
	// Every small container is pushed under the full key. With an argument
	// limit of 1 only the first records a value, so the key buffer's growth
	// is what is measured.
	body := `{"` + name + `":{` + strings.Repeat(`"":[{}],`, 1000) + `"":[{}]}}`

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, _, err := readJSON(body, maxRecursion, 1); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > uint64(16*len(body)) {
		t.Fatalf("walking a %d byte body allocated %d bytes", len(body), got)
	}
}
