// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package testing

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// The recommended configuration denies a multipart filename* whose charset is
// outside the documented allow-list (rule 200007), and a quoted part name that
// holds a filename parameter (rule 200016).
func TestRecommendedConfigMultipartDisposition(t *testing.T) {
	tests := []struct {
		name string
		// disp is the Content-Disposition parameters after "form-data; ".
		disp string
		// wantRule is the rule expected to deny the request, 0 for none.
		wantRule int
	}{
		{"plain filename", `name="f"; filename="shell.txt"`, 0},
		{"utf-8", `name="f"; filename="shell.txt"; filename*=utf-8''shell.txt`, 0},
		{"upper case iso-8859-1", `name="f"; filename="shell.txt"; filename*=ISO-8859-1''shell.txt`, 0},
		{"us-ascii", `name="f"; filename="shell.txt"; filename*=us-ascii''shell.txt`, 0},
		{"ibm037", `name="f"; filename="shell.txt"; filename*=ibm037''%a2%88%85%93%93%4b%97%88%97`, 200007},
		{"utf-16be", `name="f"; filename="shell.txt"; filename*=utf-16be''%00%73%00%68%00%65%00%6c%00%6c`, 200007},
		{"empty charset", `name="f"; filename="shell.txt"; filename*=''shell.txt`, 200007},
		{"filename inside a quoted name", `name="a; filename=shell.php; "`, 200016},
		{"filename* inside a quoted name", `name="a; filename*=UTF-8''shell.php"`, 200016},
		// A backslash inside a quoted name is also a multipart strict error,
		// so 200003 denies these before 200016 is reached.
		{"backslash before filename inside a quoted name", `name="a \\filename=shell.php; "`, 200003},
		{"backslash glued to filename inside a quoted name", `name="a\\filename=shell.php; "`, 200003},
		// 200016 does not match this upload; the escaped backslash in the
		// quoted name is a multipart strict error, so 200003 denies it.
		{"escaped backslash closing a quoted name", `name="a\\\\"; filename="x.txt"`, 200003},
		{"semicolon inside a quoted name", `name="a;b"`, 0},
		{"name inside a quoted filename", `name="f"; filename="x; name=y"`, 0},
		// A long percent-encoded filename*, as .NET writes for a non-ASCII
		// file name; ModSecurity's PCRE match limit denied it with the
		// pattern anchored on the header name.
		{"long filename* upload", `name="file"; filename="report.pdf"; filename*=utf-8''` + strings.Repeat("%E3%83%95%E3%82%A1%E3%82%A4%E3%83%AB", 21) + ".pdf", 0},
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
			body := fmt.Sprintf("--0000\r\nContent-Disposition: form-data; %s\r\n\r\ndata\r\n--0000--\r\n", tc.disp)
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
			if tc.wantRule != 0 {
				if it == nil || it.Status != 400 || it.RuleID != tc.wantRule {
					t.Fatalf("want a 400 denial by rule %d, got %+v", tc.wantRule, it)
				}
			} else if it != nil {
				t.Fatalf("want no interruption, got %+v", it)
			}
		})
	}
}
