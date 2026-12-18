// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestSecDefaultActionBlockRejected(t *testing.T) {
	for _, a := range []string{"phase:2,block,log", "phase:2,log,block", "phase:2,BLOCK"} {
		err := NewParser(corazawaf.NewWAF()).FromString(`SecDefaultAction "` + a + `"
SecRule ARGS "@rx x" "id:1,phase:2,log"`)
		if err == nil {
			t.Fatalf("expected error for %q", a)
		}
		if !strings.Contains(err.Error(), "SecDefaultAction must not use block") {
			t.Errorf("wrong error for %q: %s", a, err)
		}
	}
}

func TestSecDefaultActionOthersAccepted(t *testing.T) {
	for _, a := range []string{"phase:2,deny,status:403,log", "phase:2,pass,log", "phase:2,redirect:'http://x.test/'"} {
		if err := NewParser(corazawaf.NewWAF()).FromString(`SecDefaultAction "` + a + `"
SecRule ARGS "@rx x" "id:1,phase:2,log"`); err != nil {
			t.Errorf("unexpected error for %q: %v", a, err)
		}
	}
}
