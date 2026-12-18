// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestRecommendedConfigSelectsBodyProcessor(t *testing.T) {
	waf, err := NewWAF(NewWAFConfig().WithDirectivesFromFile("coraza.conf-recommended"))
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct {
		contentType string
		want        string
	}{
		"json":                     {"application/json", "JSON"},
		"xml":                      {"text/xml", "XML"},
		"plus json":                {"application/vnd.api+json", "JSON"},
		"json upper case":          {"Application/JSON; charset=utf-8", "JSON"},
		"no break space json":      {"\u00a0application/json", "JSON"},
		"no break space xml":       {"\u00a0text/xml", "XML"},
		"no break space soap":      {"\u00a0application/soap+xml", "XML"},
		"no break space plus json": {"\u00a0application/vnd.api+json", "JSON"},
		"ideographic space json":   {"\u3000application/json", "JSON"},
		"lone a0 byte json":        {"\xa0application/json", "JSON"},
		"lone 85 byte xml":         {"\x85text/xml", "XML"},
		"plain text":               {"text/plain", ""},
		"letter prefix":            {"xapplication/json", ""},
		"json in parameter":        {"text/plain; a=application/json", ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessURI("/", "POST", "HTTP/1.1")
			tx.AddRequestHeader("Content-Type", tc.contentType)
			tx.ProcessRequestHeaders()
			if got := tx.(plugintypes.TransactionState).Collection(variables.ReqbodyProcessor).(collection.Single).Get(); got != tc.want {
				t.Errorf("Content-Type %q: REQBODY_PROCESSOR = %q, want %q", tc.contentType, got, tc.want)
			}
		})
	}
}
