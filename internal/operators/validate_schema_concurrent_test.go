// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

// Copyright 2026 The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"sync"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestValidateSchemaConcurrentEvaluate(t *testing.T) {
	root := setupJSONSchema("schema.json", `{
		"type": "object",
		"patternProperties": {"^x-": {"type": "string"}, "^meta_": {"type": "string"}},
		"additionalProperties": false
	}`)
	op, err := NewValidateSchema(plugintypes.OperatorOptions{Arguments: "schema.json", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 3000; i++ {
				if op.Evaluate(nil, `{"x-a":"b","meta_z":"c"}`) {
					t.Error("valid document reported as a violation")
					return
				}
			}
		}()
	}
	wg.Wait()
}
