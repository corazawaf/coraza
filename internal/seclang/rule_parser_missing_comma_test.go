// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"bytes"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
)

func TestParseActionsTextAfterClosingQuote(t *testing.T) {
	tests := []struct {
		name    string
		actions string
		keys    string // keys of the parsed actions, in order
		warn    string // expected warning text, empty for none
	}{
		{"comma present", "id:1,phase:1,msg:'Attack in q',deny,status:403", "id phase msg deny status", ""},
		{"missing comma", "id:1,phase:1,msg:'Attack in q' deny,status:403", "id phase msg deny status", "parsed on its own"},
		{"missing comma no blank", "id:1,phase:1,msg:'Attack in q'deny,status:403", "id phase msg deny status", "parsed on its own"},
		{"missing comma before a value", "id:1,phase:1,msg:'x' status:403,deny", "id phase msg status deny", "parsed on its own"},
		{"missing comma before chain", "id:1,phase:1,pass,msg:'x' chain", "id phase pass msg chain", "parsed on its own"},
		{"missing comma on tag", "id:1,phase:1,tag:'a' deny", "id phase tag deny", "parsed on its own"},
		{"unknown text after quote", "id:1,phase:1,msg:'x' dney,deny", "id phase msg deny", "text after closing quote"},
		{"blank before comma", "id:1,phase:1,msg:'x' ,deny", "id phase msg deny", ""},
		{"escaped quote inside value", `id:1,phase:1,msg:'it\'s fine',deny`, "id phase msg deny", ""},
		{"last action quoted", "id:1,phase:1,deny,msg:'x'", "id phase deny msg", ""},
		{"unquoted value", "id:1,phase:1,deny,msg:plain", "id phase deny msg", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := &bytes.Buffer{}
			logger := debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(logs)
			parsed, err := parseActions(logger, tt.actions)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			var keys []string
			for _, a := range parsed {
				keys = append(keys, a.Key)
			}
			if got := strings.Join(keys, " "); got != tt.keys {
				t.Errorf("actions = %q, want %q", got, tt.keys)
			}
			if tt.warn != "" && !strings.Contains(logs.String(), tt.warn) {
				t.Errorf("want a warning with %q, log %q", tt.warn, logs.String())
			}
			if tt.warn == "" && logs.Len() != 0 {
				t.Errorf("unexpected warning %q", logs.String())
			}
		})
	}
}

func TestParseActionsMissingCommaKeepsValue(t *testing.T) {
	parsed, err := parseActions(nil, "id:1,msg:'Attack in q' deny,status:403")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range parsed {
		if a.Key == "msg" && a.Value != "Attack in q" {
			t.Errorf("msg value = %q, want %q", a.Value, "Attack in q")
		}
	}
}
