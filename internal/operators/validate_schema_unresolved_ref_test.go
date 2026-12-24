// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

// Copyright 2026 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestValidateSchemaUnresolvedRef(t *testing.T) {
	tests := []struct {
		name   string
		schema string
		fail   bool
	}{
		{"definitions ref", `{"type":"object","properties":{"c":{"$ref":"#/definitions/c"}},"definitions":{"c":{"type":"object"}}}`, true},
		{"components ref", `{"properties":{"c":{"$ref":"#/components/schemas/C"}}}`, true},
		{"missing defs target", `{"properties":{"c":{"$ref":"#/$defs/nope"}},"$defs":{"c":{"type":"object"}}}`, true},
		{"ref inside allOf", `{"allOf":[{"$ref":"#/definitions/c"}]}`, true},
		{"ref inside items", `{"type":"array","items":{"$ref":"#/definitions/c"}}`, true},
		{"defs ref resolves", `{"properties":{"c":{"$ref":"#/$defs/c"}},"$defs":{"c":{"type":"object"}}}`, false},
		{"no ref", `{"type":"object","properties":{"a":{"type":"string"}}}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewValidateSchema(plugintypes.OperatorOptions{
				Arguments: "schema.json",
				Root:      setupJSONSchema("schema.json", tt.schema),
			})
			if tt.fail && err == nil {
				t.Error("expected a load error for an unresolved $ref")
			}
			if !tt.fail && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}
