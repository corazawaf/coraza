// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

// Copyright 2026 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// The rule's own variable is what gets validated; the JSON request body kept
// in TX must not stand in for it.
func TestValidateSchemaValidatesTheRuleVariable(t *testing.T) {
	rootFS := setupJSONSchema("s.json", `{"type":"object","properties":{"id":{"type":"number"},"name":{"type":"string"}},"required":["id","name"],"additionalProperties":false}`)
	op, err := NewValidateSchema(plugintypes.OperatorOptions{Arguments: "s.json", Root: rootFS})
	if err != nil {
		t.Fatal(err)
	}
	const conforming = `{"id":1,"name":"x"}`
	const leaking = `{"id":1,"name":"bob","password_hash":"h"}`

	tests := []struct {
		name  string
		phase types.RulePhase
		tx    map[string]string
		data  string
		want  bool
	}{
		{"response leaks, request conforms", types.PhaseResponseBody, map[string]string{"json_request_body": conforming}, leaking, true},
		{"response conforms, request does not", types.PhaseResponseBody, map[string]string{"json_request_body": `{"x":1}`}, conforming, false},
		{"argument invalid, request conforms", types.PhaseRequestBody, map[string]string{"json_request_body": conforming}, `{"x":1}`, true},
		{"argument conforms, request does not", types.PhaseRequestBody, map[string]string{"json_request_body": `{"x":1}`}, conforming, false},
		{"empty value falls back to request body", types.PhaseRequestBody, map[string]string{"json_request_body": `{"x":1}`}, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			txMap := collections.NewMap(variables.TX)
			for k, v := range tc.tx {
				txMap.Set(k, []string{v})
			}
			tx := &mockTransaction{txVar: txMap, lastPhase: tc.phase}
			if got := op.Evaluate(tx, tc.data); got != tc.want {
				t.Errorf("Evaluate = %v, want %v", got, tc.want)
			}
		})
	}
}
