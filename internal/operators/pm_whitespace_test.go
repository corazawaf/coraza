// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.pm

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestPmPhrasesSplitOnWhiteSpaceRuns(t *testing.T) {
	tests := []struct {
		name, args, value string
		want              bool
	}{
		{"single space", "get head post", "delete", false},
		{"single space hit", "get head post", "HEAD", true},
		{"double space adds no empty phrase", "get  head post", "delete", false},
		{"double space keeps phrases", "get  head post", "xhead", true},
		{"triple space", "get   head", "xyz", false},
		{"tab separates phrases", "xp_cmdshell\tsp_oacreate", "exec xp_cmdshell", true},
		{"tab separates second phrase", "xp_cmdshell\tsp_oacreate", "x sp_oacreate", true},
		{"tab only is not a phrase", "xp_cmdshell\tsp_oacreate", "xyz", false},
		{"newline separates", "foo\nbar", "a bar", true},
		{"mixed white space", "foo \t\r\n bar", "zzz", false},
		{"short value is checked", "attack\tx", "x", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := newPM(plugintypes.OperatorOptions{Arguments: tt.args})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(newTestTx(), tt.value); got != tt.want {
				t.Errorf("@pm %q on %q = %v, want %v", tt.args, tt.value, got, tt.want)
			}
		})
	}
}
