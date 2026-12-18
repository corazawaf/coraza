// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// A message without data (audit parts with H but not K) must not panic the formatter.
func TestOCSFFormatterMessageWithoutData(t *testing.T) {
	al := &Log{
		Messages_: []plugintypes.AuditLogMessage{
			Message{ErrorMessage_: "[client 1.2.3.4] Access denied"},
			Message{Data_: &MessageData{Msg_: "m", Data_: "d"}},
		},
	}
	details := ocsfFormatter{}.getMatchDetails(al)
	if len(details) != 2 {
		t.Fatalf("expected 2 enrichments, got %d", len(details))
	}
	if details[0].Name != "" || details[0].Value != "" {
		t.Errorf("message without data: got name %q value %q", details[0].Name, details[0].Value)
	}
	if details[1].Name != "m" || details[1].Value != "d" {
		t.Errorf("message with data: got name %q value %q", details[1].Name, details[1].Value)
	}
}
