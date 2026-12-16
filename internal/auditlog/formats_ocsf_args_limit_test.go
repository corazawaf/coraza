// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"fmt"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func ocsfArgsLog(args map[string]string) *Log {
	post := collections.NewMap(variables.ArgsPost)
	for k, v := range args {
		post.Add(k, v)
	}
	all := collections.NewConcatKeyed(variables.Args, collections.NewMap(variables.ArgsGet), post, collections.NewMap(variables.ArgsPath))
	return &Log{Transaction_: Transaction{Request_: &TransactionRequest{Args_: all}}}
}

// The args field of the OCSF record stays bounded however large the arguments are.
func TestOCSFArgumentsBounded(t *testing.T) {
	f := ocsfFormatter{}
	big := strings.Repeat("v", 5000)
	many := map[string]string{}
	for i := 0; i < 1000; i++ {
		many[fmt.Sprintf("k%d", i)] = big[:1024]
	}
	for _, tc := range []struct {
		name  string
		args  map[string]string
		check func(t *testing.T, got string)
	}{
		{"short unchanged", map[string]string{"a": "1"}, func(t *testing.T, got string) {
			if got != "a=1," {
				t.Errorf("got %q", got)
			}
		}},
		{"long value cut", map[string]string{"a": big}, func(t *testing.T, got string) {
			if want := "a=" + big[:1024] + "...,"; got != want {
				t.Errorf("got %d bytes, want %d", len(got), len(want))
			}
		}},
		{"long key cut", map[string]string{big: "1"}, func(t *testing.T, got string) {
			if want := big[:1024] + "...=1,"; got != strings.ToLower(want) {
				t.Errorf("got %d bytes, want %d", len(got), len(want))
			}
		}},
		{"many arguments", many, func(t *testing.T, got string) {
			if len(got) > (64<<10)+2048 {
				t.Errorf("record args are %d bytes", len(got))
			}
			if !strings.HasSuffix(got, "...") {
				t.Errorf("a cut list should end with ...")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.check(t, f.getRequestArguments(ocsfArgsLog(tc.args)))
		})
	}
}
