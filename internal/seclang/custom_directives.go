// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

var (
	customDirectivesMu sync.RWMutex
	customDirectives   = map[string]plugintypes.Directive{}
)

// RegisterDirective registers a custom directive handler under name.
//
// Names are trimmed and lower-cased to match parser lookup. Built-in directive
// names and Include are reserved and rejected. An existing custom registration
// with the same name is overwritten.
func RegisterDirective(name string, handler plugintypes.Directive) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || strings.ContainsAny(name, " \t\r\n") {
		return fmt.Errorf("invalid directive name %q", name)
	}
	if handler == nil {
		return errors.New("directive handler cannot be nil")
	}
	if name == "include" {
		return fmt.Errorf("directive %q is reserved", name)
	}
	if _, ok := directivesMap[name]; ok {
		return fmt.Errorf("directive %q is already registered", name)
	}

	customDirectivesMu.Lock()
	customDirectives[name] = handler
	customDirectivesMu.Unlock()

	return nil
}

func lookupCustomDirective(name string) (plugintypes.Directive, bool) {
	customDirectivesMu.RLock()
	handler, ok := customDirectives[name]
	customDirectivesMu.RUnlock()

	return handler, ok
}
