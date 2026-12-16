// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"
	"testing/fstest"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestPMPhraseAsWritten(t *testing.T) {
	for _, tc := range []struct {
		phrase, input string
		want          bool
	}{
		{"Админ", "x Админ x", true},
		{"Админ", "x админ x", true},
		{"админ", "x Админ x", false},
		{"Ⱥ", "Ⱥ", true},
		{"caf\xe9", "x caf\xe9 x", true},
		{"caf\xe9", "x caf\ufffd x", false},
		{"Select", "x sELECT x", true},
		{"select", "x SELECT x", true},
	} {
		op, err := newPM(plugintypes.OperatorOptions{Arguments: tc.phrase})
		if err != nil {
			t.Fatal(err)
		}
		if got := op.Evaluate(newTestTx(), tc.input); got != tc.want {
			t.Errorf("@pm %q on %q: got %v, want %v", tc.phrase, tc.input, got, tc.want)
		}
	}
}

func TestPMFromFilePhraseAsWritten(t *testing.T) {
	root := fstest.MapFS{"l.dat": &fstest.MapFile{Data: []byte("Админ\ncaf\xe9\nSelect\n")}}
	op, err := newPMFromFile(plugintypes.OperatorOptions{Arguments: "l.dat", Path: []string{"."}, Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]bool{"x Админ x": true, "x админ x": true, "x caf\xe9 x": true, "x sELECT x": true, "x other x": false} {
		if got := op.Evaluate(newTestTx(), in); got != want {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}
