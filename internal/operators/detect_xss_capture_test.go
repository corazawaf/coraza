// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.detectXSS

package operators

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestDetectXSSCapturesInput(t *testing.T) {
	const payload = "<script>alert(1)</script>"
	for _, capture := range []bool{true, false} {
		tx := corazawaf.NewWAF().NewTransaction()
		tx.Capture = capture
		if !(&detectXSS{}).Evaluate(tx, payload) {
			t.Fatal("payload not detected")
		}
		want := ""
		if capture {
			want = payload
		}
		if got := strings.Join(tx.Variables().TX().Get("0"), ""); got != want {
			t.Errorf("capture=%v: TX:0 = %q, want %q", capture, got, want)
		}
	}
}

func TestDetectXSSNoMatchKeepsCapture(t *testing.T) {
	tx := corazawaf.NewWAF().NewTransaction()
	tx.Capture = true
	if (&detectXSS{}).Evaluate(tx, "plain text") {
		t.Fatal("unexpected match")
	}
	if got := strings.Join(tx.Variables().TX().Get("0"), ""); got != "" {
		t.Errorf("TX:0 = %q, want empty", got)
	}
}
