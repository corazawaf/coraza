// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"reflect"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestPMDictHex(t *testing.T) {
	tests := []struct {
		arg  string
		want []string
	}{
		{"a|42|c|44|f", []string{"aBcDf"}},
		{"|3c|script", []string{"<script"}},
		{"|ff d8 ff| mz|90 00|", []string{"\xff\xd8\xff", "mz\x90\x00"}},
		{"|7f|elf", []string{"\x7felf"}},
		{"|4 2|", []string{"|4", "2|"}}, // space inside a byte: unchanged
		{"a b", []string{"a", "b"}},
		{"a  b", []string{"a", "b"}},      // runs of white space never make an empty phrase
		{"a|4|b", []string{"a|4|b"}},      // odd digit: unchanged
		{"a|4g|b", []string{"a|4g|b"}},    // not hex: unchanged
		{"a|42", []string{"a|42"}},        // no closing bar: unchanged
		{"x||y z", []string{"x||y", "z"}}, // empty hex part: unchanged
		{"|| && foo", []string{"||", "&&", "foo"}},
		{"a|b c|d", []string{"a|b", "c|d"}},
		{"plain", []string{"plain"}},
	}
	for _, tc := range tests {
		if got := pmDict(tc.arg); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("pmDict(%q) = %q, want %q", tc.arg, got, tc.want)
		}
	}
}

func TestPMHexMatches(t *testing.T) {
	op, err := newPM(plugintypes.OperatorOptions{Arguments: "|ff d8 ff| mz|90 00|"})
	if err != nil {
		t.Fatal(err)
	}
	tx := newTestTx()
	defer tx.Close()
	if !op.Evaluate(tx, "xx\xff\xd8\xffxx") {
		t.Error("hex phrase did not match")
	}
	if op.Evaluate(tx, "hello-d8-world") {
		t.Error("fragment of the hex notation matched")
	}
}
