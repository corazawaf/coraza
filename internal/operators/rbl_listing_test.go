// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.rbl

package operators

import (
	"testing"

	"github.com/foxcpp/go-mockdns"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRblListingWithoutTXT(t *testing.T) {
	op, err := newRBL(plugintypes.OperatorOptions{Arguments: "bl.test"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mockdns.NewServerWithLogger(map[string]mockdns.Zone{
		"listed.bl.test.": {A: []string{"127.0.0.2"}},
		"both.bl.test.":   {A: []string{"127.0.0.2"}, TXT: []string{"spam"}},
	}, &testLogger{t}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.PatchNet(op.(*rbl).resolver)
	defer mockdns.UnpatchNet(op.(*rbl).resolver)

	t.Run("address record only is a listing", func(t *testing.T) {
		tx := corazawaf.NewWAF().NewTransaction()
		if !op.Evaluate(tx, "listed") {
			t.Fatal("listed name with no TXT record must match")
		}
		if got := tx.Variables().TX().Get("httpbl_msg"); len(got) != 0 {
			t.Errorf("httpbl_msg must stay unset, got %v", got)
		}
	})
	t.Run("address and TXT still match with message", func(t *testing.T) {
		tx := corazawaf.NewWAF().NewTransaction()
		if !op.Evaluate(tx, "both") {
			t.Fatal("must match")
		}
		if got := tx.Variables().TX().Get("httpbl_msg"); len(got) != 1 || got[0] != "spam" {
			t.Errorf("unexpected httpbl_msg %v", got)
		}
	})
	t.Run("unlisted name does not match", func(t *testing.T) {
		if op.Evaluate(corazawaf.NewWAF().NewTransaction(), "other") {
			t.Error("unlisted name must not match")
		}
	})
	t.Run("zoned IPv6 literal is not a listing", func(t *testing.T) {
		if op.Evaluate(corazawaf.NewWAF().NewTransaction(), "fe80::1%eth0") {
			t.Error("a zoned address is an IP literal, not a DNS answer")
		}
	})
}
