// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.restpath

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRestPathEncodedPath(t *testing.T) {
	tests := []struct {
		name, tmpl, path string
		match            bool
		id               string
	}{
		{"encoded literal", "/api/users/{id}", "/api/%75sers/42", true, "42"},
		{"encoded literal and capture", "/api/users/{id}", "/api/%75sers/a%20b", true, "a b"},
		{"encoded slash stays in capture", "/files/{name}", "/files/a%2Fb", true, "a/b"},
		{"encoded question mark stays in capture", "/files/{name}", "/files/a%3Fb", true, "a?b"},
		{"encoded percent", "/files/{name}", "/files/100%25", true, "100%"},
		{"payload decoded", "/files/{name}", "/files/%3C%3Fphp%20echo", true, "<?php echo"},
		{"plus stays plus", "/files/{name}", "/files/a+b", true, "a+b"},
		{"bad escape kept", "/files/{name}", "/files/a+%3Cb%zz", true, "a+<b%zz"},
		{"escape in template", "/a%20b/{id}", "/a%20b/7", true, "7"},
		{"escape in template, decoded path", "/a%20b/{id}", "/a b/7", true, "7"},
		{"different literal", "/api/users/{id}", "/api/%76sers/42", false, ""},
		{"query is left alone", "/files/{name}", "/files/x?q=%41", true, "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := newRESTPath(plugintypes.OperatorOptions{Arguments: tt.tmpl})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			got := op.Evaluate(tx, tt.path)
			if got != tt.match {
				t.Fatalf("match = %v, want %v", got, tt.match)
			}
			if tt.match {
				name := "id"
				if tt.tmpl == "/files/{name}" {
					name = "name"
				}
				if v := tx.Variables().ArgsPath().Get(name); len(v) != 1 || v[0] != tt.id {
					t.Errorf("ARGS_PATH:%s = %q, want %q", name, v, tt.id)
				}
			}
		})
	}
}
