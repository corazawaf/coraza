// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package plugintypes

// DirectiveOptions contains the parsed options for a custom SecLang directive.
type DirectiveOptions struct {
	// Name is the lower-case directive name as parsed.
	Name string

	// Arguments is the directive argument string, with a single enclosing
	// pair of quotes removed when present, as built-in directives receive it.
	Arguments string
}

// Directive is a handler for a custom SecLang directive registered with
// plugins.RegisterDirective. It receives the directive options during
// configuration parsing and must only configure the plugin's own operators
// or actions; it cannot add or modify rules.
type Directive func(options DirectiveOptions) error
