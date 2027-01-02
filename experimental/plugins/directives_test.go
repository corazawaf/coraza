// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package plugins_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestRegisterDirectiveValidation(t *testing.T) {
	handler := func(plugintypes.DirectiveOptions) error { return nil }

	tests := []struct {
		name      string
		directive string
		handler   plugintypes.Directive
		wantErr   string
	}{
		{name: "empty name", directive: "", handler: handler, wantErr: "invalid directive name"},
		{name: "whitespace name", directive: "   ", handler: handler, wantErr: "invalid directive name"},
		{name: "embedded space", directive: "sec custom", handler: handler, wantErr: "invalid directive name"},
		{name: "nil handler", directive: "SecTestNilHandler", handler: nil, wantErr: "cannot be nil"},
		{name: "built-in name", directive: "secRuleEngine", handler: handler, wantErr: "already registered"},
		{name: "include", directive: "Include", handler: handler, wantErr: "reserved"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := plugins.RegisterDirective(tt.directive, tt.handler)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tt.wantErr, err)
			}
		})
	}
}

func TestCustomDirectiveDispatch(t *testing.T) {
	t.Run("receives normalized name and arguments", func(t *testing.T) {
		var got plugintypes.DirectiveOptions
		err := plugins.RegisterDirective("SecTestDirectiveDispatch", func(options plugintypes.DirectiveOptions) error {
			got = options
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected registration error: %v", err)
		}

		_, err = coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`secTestDirectiveDispatch "foo bar"`))
		if err != nil {
			t.Fatalf("unexpected WAF error: %v", err)
		}
		if got.Name != "sectestdirectivedispatch" {
			t.Errorf("expected lower-case name, got %q", got.Name)
		}
		if got.Arguments != "foo bar" {
			t.Errorf("expected unquoted arguments, got %q", got.Arguments)
		}
	})

	t.Run("duplicate custom registration overwrites", func(t *testing.T) {
		called := ""
		err := plugins.RegisterDirective("SecTestDirectiveOverwrite", func(plugintypes.DirectiveOptions) error {
			called = "first"
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected registration error: %v", err)
		}
		err = plugins.RegisterDirective("SecTestDirectiveOverwrite", func(plugintypes.DirectiveOptions) error {
			called = "second"
			return nil
		})
		if err != nil {
			t.Fatalf("unexpected overwrite error: %v", err)
		}

		_, err = coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecTestDirectiveOverwrite"))
		if err != nil {
			t.Fatalf("unexpected WAF error: %v", err)
		}
		if called != "second" {
			t.Errorf("expected overwritten handler to run, got %q", called)
		}
	})

	t.Run("handler error fails WAF construction", func(t *testing.T) {
		errCustom := errors.New("custom directive failure")
		err := plugins.RegisterDirective("SecTestDirectiveError", func(plugintypes.DirectiveOptions) error {
			return errCustom
		})
		if err != nil {
			t.Fatalf("unexpected registration error: %v", err)
		}

		_, err = coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecTestDirectiveError foo"))
		if err == nil {
			t.Fatal("expected WAF construction error, got nil")
		}
		if !errors.Is(err, errCustom) {
			t.Errorf("expected errors.Is to match the handler error, got %v", err)
		}
		if !strings.Contains(err.Error(), `failed to compile the directive "sectestdirectiveerror"`) {
			t.Errorf("unexpected error text: %v", err)
		}
	})

	t.Run("unknown directive remains unknown", func(t *testing.T) {
		_, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecTestUnregistered foo"))
		if err == nil {
			t.Fatal("expected unknown directive error, got nil")
		}
		if !strings.Contains(err.Error(), `unknown directive "sectestunregistered"`) {
			t.Errorf("unexpected error text: %v", err)
		}
	})
}
