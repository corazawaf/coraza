// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestOCSFArgsCannotForgeEntries(t *testing.T) {
	tests := []struct {
		name string
		add  [][2]string
		want string
	}{
		{"plain pairs are unchanged", [][2]string{{"a", "1"}, {"b", "2"}}, "a=1,b=2,"},
		{"comma and equals in a value", [][2]string{{"comment", "hello,role=admin,approved=yes"}}, `comment=hello\,role\=admin\,approved\=yes,`},
		{"equals in a name", [][2]string{{"a=b", "c"}}, `a\=b=c,`},
		{"comma in a name", [][2]string{{"x,y", "1"}}, `x\,y=1,`},
		{"backslash stays reversible", [][2]string{{"a", `x\,y`}}, `a=x\\\,y,`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := collections.NewMap(variables.ArgsPost)
			for _, kv := range tt.add {
				m.Add(kv[0], kv[1])
			}
			al := &Log{Transaction_: Transaction{Request_: &TransactionRequest{
				Args_: collections.NewConcatKeyed(variables.Args, m),
			}}}
			if have := (ocsfFormatter{}).getRequestArguments(al); have != tt.want {
				t.Errorf("args = %q, want %q", have, tt.want)
			}
		})
	}
}

// One parameter and three parameters must not render the same record.
func TestOCSFArgsOneParameterDiffersFromThree(t *testing.T) {
	render := func(kvs ...[2]string) string {
		m := collections.NewMap(variables.ArgsPost)
		for _, kv := range kvs {
			m.Add(kv[0], kv[1])
		}
		al := &Log{Transaction_: Transaction{Request_: &TransactionRequest{
			Args_: collections.NewConcatKeyed(variables.Args, m),
		}}}
		return (ocsfFormatter{}).getRequestArguments(al)
	}
	one := render([2]string{"comment", "hello,role=admin,approved=yes"})
	three := render([2]string{"comment", "hello"}, [2]string{"role", "admin"}, [2]string{"approved", "yes"})
	if one == three {
		t.Errorf("both render as %q", one)
	}
}
