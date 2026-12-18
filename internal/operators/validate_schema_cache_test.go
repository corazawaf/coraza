//go:build !tinygo

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// cachingTransaction is a mock transaction that lets operators keep a result.
type cachingTransaction struct {
	mockTransaction
	cache map[any]any
}

func (c *cachingTransaction) OperatorCache() map[any]any { return c.cache }

func newSchemaOperator(t *testing.T) plugintypes.Operator {
	t.Helper()
	op, err := NewValidateSchema(plugintypes.OperatorOptions{
		Arguments: "s.json",
		Root:      setupJSONSchema("s.json", `{"type":"object","required":["name"]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestValidateSchemaValidatesBodyOncePerTransaction(t *testing.T) {
	op := newSchemaOperator(t)
	txMap := collections.NewMap(variables.TX)
	tx := &cachingTransaction{
		mockTransaction: mockTransaction{txVar: txMap, lastPhase: types.PhaseRequestBody},
		cache:           map[any]any{},
	}
	txMap.Set("json_request_body", []string{`{"x":1}`})

	if !op.Evaluate(tx, "") {
		t.Fatal("expected a violation")
	}
	if len(tx.cache) != 1 {
		t.Fatalf("expected one cached verdict, got %d", len(tx.cache))
	}
	// Flip the stored verdict: a second evaluation of the same body must be answered
	// from it, not by validating again. A non-empty value is validated itself (pr 83).
	for k, v := range tx.cache {
		bv := v.(bodyVerdict)
		bv.valid = true
		tx.cache[k] = bv
	}
	if op.Evaluate(tx, "") {
		t.Error("expected the stored verdict to be reused for the same body")
	}

	// A different body must be validated again.
	txMap.Set("json_request_body", []string{`{"name":"a"}`})
	if op.Evaluate(tx, "") {
		t.Error("expected a conforming body to pass")
	}
	txMap.Set("json_request_body", []string{`{"x":1}`})
	if !op.Evaluate(tx, "") {
		t.Error("expected the violating body to be reported again")
	}
}

func TestValidateSchemaCacheIsPerOperator(t *testing.T) {
	a, b := newSchemaOperator(t), newSchemaOperator(t)
	txMap := collections.NewMap(variables.TX)
	tx := &cachingTransaction{
		mockTransaction: mockTransaction{txVar: txMap, lastPhase: types.PhaseRequestBody},
		cache:           map[any]any{},
	}
	txMap.Set("json_request_body", []string{`{"x":1}`})
	a.Evaluate(tx, "")
	b.Evaluate(tx, "")
	if len(tx.cache) != 2 {
		t.Errorf("expected one entry per operator, got %d", len(tx.cache))
	}
}
