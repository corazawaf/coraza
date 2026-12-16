// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package operators

import (
	"net"
	"testing"

	"github.com/foxcpp/go-mockdns"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// An IPv4 client is looked up with its octets reversed, as blocklists publish them.
func TestRblReversesIPv4(t *testing.T) {
	op, err := newRBL(plugintypes.OperatorOptions{Arguments: "z"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mockdns.NewServerWithLogger(map[string]mockdns.Zone{
		"4.3.2.1.z.":   {A: []string{"127.0.0.2"}, TXT: []string{"listed"}},
		"01.2.3.4.z.":  {A: []string{"127.0.0.2"}, TXT: []string{"raw"}},
		"label.z.":     {A: []string{"127.0.0.2"}, TXT: []string{"label"}},
		"256.1.1.1.z.": {A: []string{"127.0.0.2"}, TXT: []string{"big"}},
		"1.1.1.256.z.": {A: []string{"127.0.0.2"}, TXT: []string{"big"}},
		"1.2.3.4.z.":   {A: []string{"127.0.0.2"}, TXT: []string{"unreversed"}},
		"1.2.3.4.5.z.": {A: []string{"127.0.0.2"}, TXT: []string{"five"}},
	}, &testLogger{t}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	r := &net.Resolver{}
	op.(*rbl).resolver = r
	srv.PatchNet(r)

	cases := []struct {
		ip     string
		listed bool
		msg    string
	}{
		{"1.2.3.4", true, "listed"},
		{"4.3.2.1", true, "unreversed"},
		{"01.2.3.4", true, "raw"},
		{"label", true, "label"},
		{"256.1.1.1", true, "big"},
		{"1.1.1.256", true, "big"},
		{"1.2.3.4.5", true, "five"},
		{"9.9.9.9", false, ""},
	}
	for _, c := range cases {
		tx := corazawaf.NewWAF().NewTransaction()
		if got := op.Evaluate(tx, c.ip); got != c.listed {
			t.Errorf("%q: listed = %v, want %v", c.ip, got, c.listed)
		}
		msg := ""
		if v := tx.Variables().TX().Get("httpbl_msg"); len(v) > 0 {
			msg = v[0]
		}
		if msg != c.msg {
			t.Errorf("%q: httpbl_msg = %q, want %q", c.ip, msg, c.msg)
		}
	}
}
