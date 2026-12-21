// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package testing

import (
	"fmt"
	"os"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// The recommended configuration denies a multipart filename* whose charset is
// outside the documented allow-list.
func TestRecommendedConfigFilenameCharset(t *testing.T) {
	tests := []struct {
		name     string
		disp     string
		wantDeny bool
	}{
		{"plain filename", `filename="shell.txt"`, false},
		{"utf-8", `filename="shell.txt"; filename*=utf-8''shell.txt`, false},
		{"upper case iso-8859-1", `filename="shell.txt"; filename*=ISO-8859-1''shell.txt`, false},
		{"us-ascii", `filename="shell.txt"; filename*=us-ascii''shell.txt`, false},
		{"ibm037", `filename="shell.txt"; filename*=ibm037''%a2%88%85%93%93%4b%97%88%97`, true},
		{"utf-16be", `filename="shell.txt"; filename*=utf-16be''%00%73%00%68%00%65%00%6c%00%6c`, true},
		{"empty charset", `filename="shell.txt"; filename*=''shell.txt`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().
				WithRootFS(os.DirFS("..")).
				WithDirectives("Include coraza.conf-recommended\nSecRuleEngine On"))
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer func() {
				tx.ProcessLogging()
				_ = tx.Close()
			}()
			body := fmt.Sprintf("--0000\r\nContent-Disposition: form-data; name=\"f\"; %s\r\n\r\ndata\r\n--0000--\r\n", tc.disp)
			tx.ProcessConnection("127.0.0.1", 1234, "127.0.0.1", 80)
			tx.ProcessURI("/upload", "POST", "HTTP/1.1")
			tx.AddRequestHeader("Host", "www.example.com")
			tx.AddRequestHeader("Content-Type", "multipart/form-data; boundary=0000")
			tx.AddRequestHeader("Content-Length", fmt.Sprint(len(body)))
			tx.ProcessRequestHeaders()
			if _, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			it := tx.Interruption()
			if tc.wantDeny {
				if it == nil || it.Status != 400 || it.RuleID != 200007 {
					t.Fatalf("want a 400 denial by rule 200007, got %+v", it)
				}
			} else if it != nil {
				t.Fatalf("want no interruption, got %+v", it)
			}
		})
	}
}
