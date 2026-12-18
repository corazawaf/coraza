// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.validateSchema

// Copyright 2025 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestValidateSchemaRefusesOlderDraftKeywords(t *testing.T) {
	refused := map[string]string{
		"definitions":         `{"definitions":{"a":{"type":"string"}},"properties":{"x":{"$ref":"#/definitions/a"}}}`,
		"dependencies":        `{"dependencies":{"a":["b"]}}`,
		"nested dependencies": `{"properties":{"x":{"dependencies":{"a":["b"]}}}}`,
		"in allOf":            `{"allOf":[{"definitions":{}}]}`,
		"in items":            `{"items":{"extends":{}}}`,
		"$recursiveRef":       `{"$recursiveAnchor":true,"properties":{"c":{"$recursiveRef":"#"}}}`,
		"divisibleBy":         `{"divisibleBy":2}`,
		"disallow":            `{"disallow":"string"}`,
		"in $defs":            `{"$defs":{"a":{"dependencies":{"a":["b"]}}}}`,
	}
	for name, schema := range refused {
		t.Run("refuse "+name, func(t *testing.T) {
			_, err := NewValidateSchema(plugintypes.OperatorOptions{
				Arguments: "s.json",
				Root:      setupJSONSchema("s.json", schema),
			})
			if err == nil || !strings.Contains(err.Error(), "unsupported JSON Schema keyword") {
				t.Fatalf("expected an unsupported keyword error, got %v", err)
			}
		})
	}

	accepted := map[string]string{
		"2020-12":               `{"$defs":{"a":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/a"}},"dependentRequired":{"a":["b"]}}`,
		"property named so":     `{"properties":{"definitions":{"type":"string"},"dependencies":{"type":"string"}}}`,
		"enum value":            `{"enum":[{"definitions":1}]}`,
		"const and default":     `{"const":{"extends":1},"default":{"disallow":1}}`,
		"required property":     `{"required":["definitions","dependencies"]}`,
		"dependentRequired key": `{"dependentRequired":{"definitions":["extends"]}}`,
	}
	for name, schema := range accepted {
		t.Run("accept "+name, func(t *testing.T) {
			if _, err := NewValidateSchema(plugintypes.OperatorOptions{
				Arguments: "s.json",
				Root:      setupJSONSchema("s.json", schema),
			}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
