// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package testing

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/seclang"
)

const mixedRules = `
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS_POST "@contains <script>" "id:1001,phase:2,deny,status:403"
SecRule FILES "@endsWith .jsp" "id:1002,phase:2,deny,status:403"
`

// A form parser such as net/http MultipartReader reads multipart/mixed as a form,
// so its fields and uploads must reach the same rules as multipart/form-data.
func TestMultipartMixedIsInspectedAsForm(t *testing.T) {
	script := "--XyZ\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n<script>alert(1)</script>\r\n--XyZ--\r\n"
	upload := "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.jsp\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--XyZ--\r\n"
	benign := "--XyZ\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nhello\r\n--XyZ--\r\n"
	tests := []struct {
		name        string
		contentType string
		body        string
		wantStatus  int
	}{
		{"form-data script field", "multipart/form-data; boundary=XyZ", script, 403},
		{"form-data upload", "multipart/form-data; boundary=XyZ", upload, 403},
		{"mixed script field", "multipart/mixed; boundary=XyZ", script, 403},
		{"mixed upload", "multipart/mixed; boundary=XyZ", upload, 403},
		{"mixed upper case type", "Multipart/Mixed; boundary=XyZ", script, 403},
		{"mixed benign field", "multipart/mixed; boundary=XyZ", benign, 0},
		{"related is left alone", "multipart/related; boundary=XyZ", script, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := seclang.NewParser(waf).FromString(mixedRules); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessConnection("127.0.0.1", 1234, "127.0.0.1", 80)
			tx.ProcessURI("/upload", "POST", "HTTP/1.1")
			tx.AddRequestHeader("Content-Type", tt.contentType)
			tx.ProcessRequestHeaders()
			if _, _, err := tx.WriteRequestBody([]byte(tt.body)); err != nil {
				t.Fatal(err)
			}
			it, err := tx.ProcessRequestBody()
			if err != nil {
				t.Fatal(err)
			}
			have := 0
			if it != nil {
				have = it.Status
			}
			if have != tt.wantStatus {
				t.Errorf("status %d, want %d", have, tt.wantStatus)
			}
		})
	}
}
