// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package plugins

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/seclang"
)

// DirectiveHandler is the callback invoked for a custom SecLang directive.
type DirectiveHandler = plugintypes.Directive

// RegisterDirective registers a custom SecLang directive.
//
// Directive names are case-insensitive. Built-in directive names and Include
// are rejected, and registering an existing custom name replaces its handler.
// Registration is safe for concurrent use; plugins should register from init.
//
// The handler runs while a WAF configuration is parsed, in configuration order.
// It may only feed configuration into the plugin's own operators or actions and
// cannot add or modify rules, so it must appear before the rules that depend on
// that configuration. The registry and any state kept by the handler are
// process-global and shared by every WAF instance; handlers must synchronize
// that state.
func RegisterDirective(name string, handler DirectiveHandler) error {
	return seclang.RegisterDirective(name, handler)
}
