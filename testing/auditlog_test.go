// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Audit logs are currently disabled for tinygo

//go:build !tinygo

package testing

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/auditlog"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/seclang"
)

func TestAuditLogMessages(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)

	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogParts ABCDEFGHIJKZ
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,log,msg:'unconditional match'"
	`); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file.Name())

	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	al := tx.AuditLog()
	if len(al.Messages()) != 1 {
		t.Errorf("Expected 1 message, got %d", len(al.Messages()))
	}
	if al.Messages()[0].Message() != "unconditional match" {
		t.Errorf("Expected message 'unconditional match', got '%s'", al.Messages()[0].Message())
	}
	tx.ProcessLogging()
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	var al2 auditlog.Log
	if err := json.NewDecoder(file).Decode(&al2); err != nil {
		t.Error(err)
	}
	if len(al2.Messages()) != 1 {
		t.Fatalf("Expected 1 message, got %d", len(al2.Messages()))
	}
	if al2.Messages()[0].Message() != "unconditional match" {
		t.Errorf("Expected message %q, got %q", "unconditional match", al2.Messages()[0].Message())
	}
}

func TestAuditLogRelevantOnly(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine RelevantOnly
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogRelevantStatus 401
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,log,msg:'unconditional match'"
	`); err != nil {
		t.Fatal(err)
	}

	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al2 auditlog.Log
	// this should fail, there should be no log
	if err := json.NewDecoder(file).Decode(&al2); err == nil {
		t.Error(err)
	}
}

func TestAuditLogRelevantOnlyOk(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	defer os.Remove(file.Name())
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine RelevantOnly
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogRelevantStatus ".*"
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,log,msg:'unconditional match'"
	`); err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al2 auditlog.Log
	// this should pass as it matches any status
	if err := json.NewDecoder(file).Decode(&al2); err != nil {
		t.Error(err)
	}
}

func TestAuditLogRelevantOnlyNoAuditlogNoRelevantStatus(t *testing.T) {
	// When a rule matches with noauditlog AND the response status does not match
	// SecAuditLogRelevantStatus, no audit log should be written.
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine RelevantOnly
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogRelevantStatus "^5"
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,noauditlog,msg:'unconditional match'"
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al2 auditlog.Log
	// Status is 200 (not 5xx), and no auditlog action → should not log
	if err := json.NewDecoder(file).Decode(&al2); err == nil {
		t.Errorf("there should be no audit log, got %v", al2)
	}
}

func TestAuditLogRelevantOnlyNoAuditlogButRelevantStatus(t *testing.T) {
	// When a rule matches with noauditlog BUT the response status matches
	// SecAuditLogRelevantStatus, the audit log should still be written (OR semantics).
	// Regression test for https://github.com/corazawaf/coraza/issues/1576
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine RelevantOnly
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogRelevantStatus ".*"
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,noauditlog,msg:'unconditional match'"
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al2 auditlog.Log
	// Status matches SecAuditLogRelevantStatus ".*" → should log despite noauditlog
	if err := json.NewDecoder(file).Decode(&al2); err != nil {
		t.Errorf("expected audit log to be written when status matches SecAuditLogRelevantStatus, got error: %v", err)
	}
}

func TestAuditLogOnWithNoLog(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogParts ABCHIJKZ
		SecAuditLogRelevantStatus ".*"
		# auditlog tells that the transaction will have to log matches meant to be logged (not the ones with nolog)
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,nolog,msg:'nolog message'"
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al2 auditlog.Log
	// there should be no audit log because of nolog
	if err := json.NewDecoder(file).Decode(&al2); err == nil {
		if al2.Messages() != nil {
			t.Errorf("Unexpected rule logged")
		}
	} else {
		t.Error(err)
	}
}

func TestAuditLogOnNoLogAuditLog(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogParts ABCHIJKZ
		SecAuditLogRelevantStatus ".*"
		# auditlog tells that the transaction will have to log matches meant to be logged (not the ones with nolog)
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,nolog,auditlog,msg:'unconditional match'"
	`); err != nil {
		t.Fatal(err)
	}
	// generate a random tmp file
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al auditlog.Log
	if err := json.NewDecoder(file).Decode(&al); err != nil {
		t.Error(err)
	}
	if len(al.Messages()) != 1 {
		t.Fatalf("Expected 1 message, got %d", len(al.Messages()))
	}
	if al.Messages()[0].Message() != "unconditional match" {
		t.Errorf("Expected message %q, got %q", "unconditional match", al.Messages()[0].Message())
	}
}

func TestAuditLogRequestMethodURIProtocol(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()

	// The audit log records the target as sent (REQUEST_URI_RAW), not the decoded REQUEST_URI.
	uri := "/some-url%2Fx?a=%41"
	method := "POST"
	proto := "HTTP/1.1"

	tx.ProcessURI(uri, method, proto)
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al2 auditlog.Log
	if err := json.NewDecoder(file).Decode(&al2); err != nil {
		t.Error(err)
	}
	trans := al2.Transaction()
	if trans == nil {
		t.Fatalf("Expected 1 transaction, got nil")
	}
	req := trans.Request()
	if req == nil {
		t.Fatalf("Expected 1 request, got nil")
	}
	if req.URI() != uri {
		t.Fatalf("Expected %s uri, got %s", uri, req.URI())
	}
	if req.Method() != method {
		t.Fatalf("Expected %s method, got %s", method, req.Method())
	}
	if req.Protocol() != proto {
		t.Fatalf("Expected %s protocol, got %s", proto, req.Protocol())
	}
}

func TestAuditLogRequestBody(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
		SecRequestBodyAccess On
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	params := "somepost=data"
	_, _, err = tx.ReadRequestBodyFrom(strings.NewReader(params))
	if err != nil {
		t.Error(err)
	}
	_, err = tx.ProcessRequestBody()
	if err != nil {
		t.Error(err)
	}
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al2 auditlog.Log
	if err := json.NewDecoder(file).Decode(&al2); err != nil {
		t.Error(err)
	}
	trans := al2.Transaction()
	if trans == nil {
		t.Fatalf("Expected 1 transaction, got nil")
	}
	req := trans.Request()
	if req == nil {
		t.Fatalf("Expected 1 request, got nil")
	}
	if req.Body() != params {
		t.Fatalf("Expected %s uri, got %s", params, req.Body())
	}
}

// Arule expected to be logged (log and auditlog flags enabled) should
// print the error message in the audit log as part of the H section.
func TestAuditLogHFlag(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogParts AHZ
		SecAuditLogRelevantStatus ".*"
		# An audit log should contain messages section on H flag included
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,log,auditlog,msg:'expected rule message'"
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al auditlog.Log
	if err := json.NewDecoder(file).Decode(&al); err != nil {
		t.Error(err)
	}
	if len(al.Messages()) != 1 {
		t.Fatalf("Expected 1 message, got %d", len(al.Messages()))
	}
	type auditLogWithErrMesg interface{ ErrorMessage() string }
	alWithErrMsg, ok := al.Messages()[0].(auditLogWithErrMesg)
	if !ok {
		t.Fatalf("Expected message to be of type auditLogWithErrMesg")
	}
	expected := "expected rule message"
	if !strings.Contains(alWithErrMsg.ErrorMessage(), expected) {
		t.Errorf("Expected audit log to contain %q, got %q", expected, alWithErrMsg.ErrorMessage())
	}
}

func TestAuditLogWithKFlagWithoutHFlag(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogParts ABCKZ
		SecAuditLogRelevantStatus ".*"
		# auditlog should not contain error logs without H flag included
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,log,auditlog,msg:'unexpected logged message'"
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	// now we read file
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al auditlog.Log
	if err := json.NewDecoder(file).Decode(&al); err != nil {
		t.Error(err)
	}
	if len(al.Messages()) != 1 {
		t.Fatalf("Expected 1 message, got %d", len(al.Messages()))
	}
	type auditLogWithErrMesg interface{ ErrorMessage() string }
	alWithErrMsg, ok := al.Messages()[0].(auditLogWithErrMesg)
	if !ok {
		t.Fatalf("Expected message to be of type auditLogWithErrMesg")
	}
	notExpected := "unexpected logged message"
	if strings.Contains(alWithErrMsg.ErrorMessage(), notExpected) {
		t.Errorf("Not expected audit log to contain %q, got %q", notExpected, alWithErrMsg.ErrorMessage())
	}
}
func TestAuditLogRelevantOnlyDetectionOnly(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine RelevantOnly
		SecAuditLogFormat json
		SecAuditLogType serial
		SecAuditLogRelevantStatus "403"
		SecRule ARGS "@unconditionalMatch" "id:1,phase:1,deny,log,auditlog,msg:'expected rule message'"
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.AddGetRequestArgument("test", "test")
	tx.ProcessRequestHeaders()
	// now we read file
	if _, err = file.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	var al auditlog.Log
	if err = json.NewDecoder(file).Decode(&al); err != nil {
		t.Fatal(err)
	}
	if len(al.Messages()) != 1 {
		t.Fatalf("Expected 1 message, got %d", len(al.Messages()))
	}
	type auditLogWithErrMesg interface{ ErrorMessage() string }
	alWithErrMsg, ok := al.Messages()[0].(auditLogWithErrMesg)
	if !ok {
		t.Fatalf("Expected message to be of type auditLogWithErrMesg")
	}
	expected := "expected rule message"
	if !strings.Contains(alWithErrMsg.ErrorMessage(), expected) {
		t.Errorf("Expected audit log to contain %q, got %q", expected, alWithErrMsg.ErrorMessage())
	}
}

func TestAuditLogRecordCarriesSeverityAndHTTPVersion(t *testing.T) {
	waf := corazawaf.NewWAF()
	parser := seclang.NewParser(waf)
	if err := parser.FromString(`
		SecRuleEngine DetectionOnly
		SecAuditEngine On
		SecAuditLogFormat json
		SecAuditLogType serial
		SecRule REQUEST_URI "@unconditionalMatch" "id:1,phase:1,pass,log,severity:'NOTICE'"
	`); err != nil {
		t.Fatal(err)
	}
	file, err := os.CreateTemp(t.TempDir(), "tmp.log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.ProcessURI("/some-url", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := file.Seek(0, 0); err != nil {
		t.Error(err)
	}
	tx.ProcessLogging()
	var al auditlog.Log
	if err := json.NewDecoder(file).Decode(&al); err != nil {
		t.Fatal(err)
	}
	if got := al.Transaction().HighestSeverity(); got != "5" {
		t.Errorf("Expected highest severity 5, got %q", got)
	}
	if got := al.Transaction().Request().HTTPVersion(); got != "HTTP/1.1" {
		t.Errorf("Expected HTTP/1.1 http version, got %q", got)
	}
}

// Not a profile: profile.ExpectedOutput has no assertion on the audit log record.
func TestAuditLogNativeParts(t *testing.T) {
	tests := []struct {
		name       string
		parts      string
		contains   []string
		notContain []string
	}{
		{
			name:     "default parts",
			contains: []string{"-A--\n", " 10.1.2.3 5555 127.0.0.1 80\n", "-F--\n"},
		},
		{
			name:       "explicit parts",
			parts:      "SecAuditLogParts ABZ",
			contains:   []string{"-A--\n", "-B--\n"},
			notContain: []string{"-F--\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			parser := seclang.NewParser(waf)
			file, err := os.CreateTemp(t.TempDir(), "tmp.log")
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			if err := parser.FromString(fmt.Sprintf("SecAuditLog %s", file.Name())); err != nil {
				t.Fatal(err)
			}
			if err := parser.FromString(`
				SecAuditEngine On
				SecAuditLogFormat Native
				SecAuditLogType Serial
				` + tt.parts); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			tx.ProcessConnection("10.1.2.3", 5555, "127.0.0.1", 80)
			tx.ProcessURI("/", "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			tx.ProcessLogging()

			b, err := os.ReadFile(file.Name())
			if err != nil {
				t.Fatal(err)
			}
			record := string(b)
			for _, s := range tt.contains {
				if !strings.Contains(record, s) {
					t.Errorf("expected record to contain %q, got:\n%s", s, record)
				}
			}
			for _, s := range tt.notContain {
				if strings.Contains(record, s) {
					t.Errorf("expected record not to contain %q, got:\n%s", s, record)
				}
			}
			if !strings.HasSuffix(strings.TrimSpace(record), "-Z--") {
				t.Errorf("expected record to end with the Z boundary, got:\n%s", record)
			}
		})
	}
}
