// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"testing"
	"time"
)

// Only the first Content-Type selects the body processor, however many follow it.
func TestAddRequestHeaderRepeatedContentType(t *testing.T) {
	const n = 60000
	for _, tc := range []struct {
		name, first, want string
	}{
		{"first selects", "application/x-www-form-urlencoded", "URLENCODED"},
		{"first unknown", "text/plain", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := NewWAF().NewTransaction()
			start := time.Now()
			tx.AddRequestHeader("Content-Type", tc.first)
			for i := 1; i < n; i++ {
				tx.AddRequestHeader("Content-Type", "multipart/form-data; boundary=x")
			}
			if d := time.Since(start); d > time.Second {
				t.Errorf("%d headers took %v", n, d)
			}
			if got := tx.variables.reqbodyProcessor.Get(); got != tc.want {
				t.Errorf("processor %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("pooled transaction starts fresh", func(t *testing.T) {
		waf := NewWAF()
		tx := waf.NewTransaction()
		tx.AddRequestHeader("Content-Type", "text/plain")
		if err := tx.Close(); err != nil {
			t.Fatal(err)
		}
		tx = waf.NewTransaction()
		tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
		if got := tx.variables.reqbodyProcessor.Get(); got != "URLENCODED" {
			t.Errorf("processor %q, want URLENCODED", got)
		}
	})
}
