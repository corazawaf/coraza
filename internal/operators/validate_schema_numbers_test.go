//go:build !tinygo

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestValidateSchemaLargeIntegers(t *testing.T) {
	tests := []struct {
		name   string
		schema string
		data   string
		want   bool // true means violation
	}{
		{"enum exact", `{"enum":[175928847299117056]}`, `175928847299117056`, false},
		{"enum rounded neighbour", `{"enum":[175928847299117056]}`, `175928847299117057`, true},
		{"enum other neighbour", `{"enum":[175928847299117056]}`, `175928847299117058`, true},
		{"enum far away", `{"enum":[175928847299117056]}`, `175928847299117999`, true},
		{"enum schema number is the rounded one", `{"enum":[175928847299117057]}`, `175928847299117056`, true},
		{"enum second value", `{"enum":[1,381870481475829760]}`, `381870481475829760`, false},
		{"const neighbour", `{"const":9007199254740992}`, `9007199254740993`, true},
		{"const exact", `{"const":9007199254740992}`, `9007199254740992`, false},
		{"const exponent spelling", `{"const":10000000000000000}`, `1e16`, false},
		{"const fraction spelling", `{"const":10000000000000000}`, `10000000000000000.0`, false},
		{"maximum exponent spelling", `{"properties":{"a":{"maximum":10000000000000000}}}`, `{"a":1e16}`, false},
		{"maximum above", `{"maximum":9223372036854775807}`, `9223372036854775808`, true},
		{"maximum exact", `{"maximum":9223372036854775807}`, `9223372036854775807`, false},
		{"maximum far below", `{"maximum":9223372036854775807}`, `9007199254740993000`, false},
		{"unrelated large number", `{"type":"integer"}`, `175928847299117057`, false},
		{"small numbers", `{"enum":[1,2.5]}`, `2.5`, false},
		{"nested neighbour", `{"properties":{"id":{"enum":[175928847299117056]}}}`, `{"id":175928847299117057}`, true},
		{"trailing data", `{"type":"integer"}`, `1 2`, true},
		{"out of range", `{"type":"number"}`, `1e999`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := NewValidateSchema(plugintypes.OperatorOptions{
				Arguments: "s.json",
				Root:      setupJSONSchema("s.json", tt.schema),
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(nil, tt.data); got != tt.want {
				t.Errorf("Evaluate(%s) = %v, want %v", tt.data, got, tt.want)
			}
		})
	}
}
