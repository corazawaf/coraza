// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRestPathLiteralText(t *testing.T) {
	tests := []struct {
		template string
		uri      string
		want     bool
		id       string
	}{
		{"/fhir/Patient/{id}/$everything", "/fhir/Patient/1/$everything", true, "1"},
		{"/fhir/Patient/{id}/$everything", "/fhir/Patient/1'OR'1'='1/$everything", true, "1'OR'1'='1"},
		{"/odata/Products({id})/$value", "/odata/Products(1'or'1)/$value", true, "1'or'1"},
		{"/v1/users/{id}/+1", "/v1/users/7/+1", true, "7"},
		{"/v1/users/{id}/+1", "/v1/users/7//1", false, ""},
		{"/a+b/{id}", "/a+b/5", true, "5"},
		{"/a+b/{id}", "/aab/5", false, ""},
		{"/v1/[x]/{id}", "/v1/[x]/5", true, "5"},
		{"/v1/[x]/{id}", "/v1/x/5", false, ""},
		{"/files/*/{id}", "/files/*/5", true, "5"},
		{"/files/*/{id}", "/files/abc/5", false, ""},
		{"/x.y/{id}", "/xzy/5", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.template+" "+tt.uri, func(t *testing.T) {
			rp, err := newRESTPath(plugintypes.OperatorOptions{Arguments: tt.template})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			if got := rp.Evaluate(tx, tt.uri); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			if tt.want {
				if v := tx.Variables().ArgsPath().Get("id"); len(v) == 0 || v[0] != tt.id {
					t.Errorf("id = %v, want %q", v, tt.id)
				}
			}
		})
	}
}
