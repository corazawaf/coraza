// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.validateSchema

package operators

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/memoize"
)

// It needs a changing HTTP server and a shared memoizer, so it is not an engine profile.
func TestValidateSchemaRemoteRefIsNotShared(t *testing.T) {
	tests := []struct {
		name       string
		first      string
		firstCode  int
		second     string
		wantSecond bool
	}{
		{"document changed", `{"enum":["guest","admin"]}`, 200, `{"enum":["guest"]}`, true},
		{"document was unreachable", ``, 503, `{"enum":["guest"]}`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			body, code := tc.first, tc.firstCode
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(code)
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			schema := fmt.Sprintf(`{"type":"object","properties":{"role":{"$ref":%q}},"required":["role"]}`, srv.URL+"/role.json")
			root := fstest.MapFS{"s.json": {Data: []byte(schema)}}
			build := func(ownerID uint64, expectErr bool) plugintypes.Operator {
				op, err := NewValidateSchema(plugintypes.OperatorOptions{
					Arguments: "s.json", Root: root, Memoizer: memoize.NewMemoizer(ownerID),
				})
				if expectErr {
					if err == nil {
						t.Fatal("expected initialization error on unreachable remote $ref")
					}
					return nil
				}
				if err != nil {
					t.Fatal(err)
				}
				return op
			}
			defer memoize.Release(1)
			defer memoize.Release(2)
			build(1, tc.firstCode >= 400)
			body, code = tc.second, 200
			op2 := build(2, false)
			// admin is violating (true) once the second document is fetched; the first
			// operator keeps what it fetched, the second must see the new document.
			if got := op2.Evaluate(nil, `{"role":"admin"}`); got != tc.wantSecond {
				t.Errorf("second operator: admin violation = %v, want %v", got, tc.wantSecond)
			}
			if calls.Load() < 2 {
				t.Errorf("document fetched %d time(s), want one fetch per operator", calls.Load())
			}
		})
	}
}
