//go:build !tinygo

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func newBoundTestOperator(t *testing.T) plugintypes.Operator {
	t.Helper()
	op, err := NewValidateSchema(plugintypes.OperatorOptions{
		Arguments: "s.json",
		Root: setupJSONSchema("s.json", `{"type":"object","properties":{
			"tags":{"type":"array","maxItems":10,"items":{"type":"string"}}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestValidateSchemaWideDocumentIsBounded(t *testing.T) {
	op := newBoundTestOperator(t)
	doc := `{"tags":[` + strings.Repeat("[],", 400000) + `[]]}`
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := op.Evaluate(nil, doc)
	runtime.ReadMemStats(&after)
	if !got {
		t.Error("a document over the value limit must be a violation")
	}
	// Validating every item would keep hundreds of MB of results.
	if n := after.TotalAlloc - before.TotalAlloc; n > 100<<20 {
		t.Errorf("allocated %d bytes, want under 100 MiB", n)
	}
}

func TestValidateSchemaValueLimitEdge(t *testing.T) {
	op := newBoundTestOperator(t)
	small := `{"tags":[` + strings.Repeat(`"a",`, 4) + `"a"]}`
	if op.Evaluate(nil, small) {
		t.Error("a small conforming document must pass")
	}
	if !op.Evaluate(nil, `{"tags":[`+strings.Repeat(`"a",`, 20)+`"a"]}`) {
		t.Error("maxItems violation must still be reported")
	}
	atLimit := `[` + strings.Repeat("1,", maxSchemaValues-2) + `1]`
	if tooManyValues(mustJSON(t, atLimit), maxSchemaValues) {
		t.Error("a document of exactly the limit must be accepted")
	}
	if !tooManyValues(mustJSON(t, `[`+strings.Repeat("1,", maxSchemaValues)+`1]`), maxSchemaValues) {
		t.Error("a document over the limit must be refused")
	}
}

func mustJSON(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestValidateSchemaArgumentLimit(t *testing.T) {
	op, err := NewValidateSchema(plugintypes.OperatorOptions{
		Arguments:     "s.json",
		Root:          setupJSONSchema("s.json", `{"type":"array"}`),
		ArgumentLimit: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if op.Evaluate(nil, `[1,2,3]`) {
		t.Error("a document at SecArgumentsLimit must be accepted")
	}
	if !op.Evaluate(nil, `[1,2,3,4]`) {
		t.Error("a document over SecArgumentsLimit must be refused")
	}
	if !op.Evaluate(nil, `[[],[],[],[]]`) {
		t.Error("empty containers must count against the limit")
	}
}
