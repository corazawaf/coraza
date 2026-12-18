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

func TestValidateSchemaDuplicateNames(t *testing.T) {
	root := setupJSONSchema("s.json", `{
		"type": "object",
		"properties": {
			"role": {"enum": ["guest", "member"]},
			"tags": {"type": "array"},
			"inner": {"type": "object"}
		}
	}`)
	op, err := NewValidateSchema(plugintypes.OperatorOptions{Arguments: "s.json", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	v := op.(*validateSchema)
	tests := []struct {
		name, doc string
		valid     bool
	}{
		{"single member", `{"role":"member"}`, true},
		{"forbidden first, allowed last", `{"role":"admin","role":"member"}`, false},
		{"allowed first, allowed last", `{"role":"guest","role":"member"}`, false},
		{"forbidden last", `{"role":"member","role":"admin"}`, false},
		{"escaped name repeats", `{"role":"member","\u0072ole":"member"}`, false},
		{"nested repeat", `{"inner":{"a":1,"a":2}}`, false},
		{"repeat inside array element", `{"tags":[{"a":1,"a":2}]}`, false},
		{"same name in sibling objects", `{"tags":[{"a":1},{"a":2}],"inner":{"a":3}}`, true},
		{"same name at two depths", `{"role":"member","inner":{"role":"x"}}`, true},
		{"array of scalars", `{"tags":["a","a"]}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := v.isValidJSON(nil, tt.doc); got != tt.valid {
				t.Errorf("isValidJSON(%s) = %v, want %v", tt.doc, got, tt.valid)
			}
		})
	}
}
