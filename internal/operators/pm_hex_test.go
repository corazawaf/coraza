// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"reflect"
	"testing"
	"testing/fstest"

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

// TestPMHexMatches builds each operator that reads the |hex| notation; the
// phrase file comes from an in-memory filesystem.
func TestPMHexMatches(t *testing.T) {
	const file = "# |3c|script is a comment\n|3c|script\n  foo|0d 0a|bar  \nstring|int|float\n|20 09|\n"
	tests := []struct {
		name  string
		op    string
		arg   string
		input string
		want  bool
	}{
		{"pm hex phrase", "pm", "|ff d8 ff| mz|90 00|", "xx\xff\xd8\xffxx", true},
		{"pm notation is not matched literally", "pm", "|ff d8 ff| mz|90 00|", "hello-d8-world", false},
		{"pmFromFile hex line", "pmFromFile", "hex.data", "<script>", true},
		{"pmf hex line keeps inner white space", "pmf", "hex.data", "foo\r\nbar", true},
		{"pmFromFile notation is not matched literally", "pmFromFile", "hex.data", "|3C|SCRIPT", false},
		{"pmFromFile malformed hex stays literal", "pmFromFile", "hex.data", "string|int|float", true},
		{"pmFromFile white space line adds no phrase", "pmFromFile", "hex.data", " \t", false},
		{"pmFromDataset hex entry, decoded # is not a comment", "pmFromDataset", "hex", "#include <x>", true},
		{"pmFromDataset decoded non-ASCII entry folds case", "pmFromDataset", "hex", "l'été", true},
		{"strmatch hex", "strmatch", "|3c|script", "<script>", true},
		{"strmatch notation is not matched literally", "strmatch", "|3c|script", "|3c|script", false},
		{"strmatch decoded bytes are not a macro", "strmatch", "|25|{tx.x}", "%{tx.x}", true},
		{"strmatch malformed hex stays literal", "strmatch", "a|b", "a|b", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			op, err := Get(tc.op, plugintypes.OperatorOptions{
				Arguments: tc.arg,
				Path:      []string{"."},
				Root:      fstest.MapFS{"hex.data": {Data: []byte(file)}},
				Datasets:  map[string][]string{"hex": {"|23|include", "|c3 89|t|c3 89|"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			tx := newTestTx()
			defer tx.Close()
			if got := op.Evaluate(tx, tc.input); got != tc.want {
				t.Errorf("@%s %q on %q = %v, want %v", tc.op, tc.arg, tc.input, got, tc.want)
			}
		})
	}
}
