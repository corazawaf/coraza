// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Audit logs are currently disabled for tinygo

//go:build !tinygo

package testing

import (
	"fmt"
	"os"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/seclang"
)

func TestRelevantStatusAuditedWithEngineOff(t *testing.T) {
	tests := []struct {
		name       string
		engine     string
		extraRule  string
		status     int
		wantRecord bool
	}{
		{"SecRuleEngine Off, relevant status", "Off", "", 500, true},
		{"ctl:ruleEngine=Off, relevant status", "On", `SecAction "id:1,phase:1,pass,nolog,ctl:ruleEngine=Off"`, 500, true},
		{"SecRuleEngine Off, other status", "Off", "", 200, false},
		{"engine On, relevant status", "On", "", 500, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			parser := seclang.NewParser(waf)
			file, err := os.CreateTemp(t.TempDir(), "audit.log")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			conf := fmt.Sprintf(`
				SecRuleEngine %s
				SecAuditEngine RelevantOnly
				SecAuditLogFormat json
				SecAuditLogType serial
				SecAuditLogRelevantStatus "^5"
				SecAuditLog %s
				%s
			`, tt.engine, file.Name(), tt.extraRule)
			if err := parser.FromString(conf); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			tx.ProcessConnection("127.0.0.1", 1234, "127.0.0.1", 80)
			tx.ProcessURI("/", "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			tx.ProcessResponseHeaders(tt.status, "HTTP/1.1")
			if _, err := tx.ProcessResponseBody(); err != nil {
				t.Fatal(err)
			}
			tx.ProcessLogging()
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(file.Name())
			if err != nil {
				t.Fatal(err)
			}
			if have := info.Size() > 0; have != tt.wantRecord {
				t.Errorf("status %d: audit record written = %v, want %v", tt.status, have, tt.wantRecord)
			}
		})
	}
}
