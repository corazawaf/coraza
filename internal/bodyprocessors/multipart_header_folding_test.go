// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartPartHeaderFoldingIsFlagged(t *testing.T) {
	const b = "--XB"
	tests := []struct {
		name string
		body string
		want string
	}{
		{"whitespace-only line before a header",
			b + "\r\nContent-Disposition: form-data; name=\"comment\"\r\n \r\nX-Note: x\r\n\r\nhello\r\n" + b + "--\r\n", "1"},
		{"folded parameter",
			b + "\nContent-Disposition: form-data;\n name=\"a\"\n\nvalue\n" + b + "--\n", "1"},
		{"tab folded header in a later part",
			b + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" + b + "\r\nContent-Disposition: form-data; name=\"b\"\r\nX-A: 1\r\n\t2\r\n\r\n2\r\n" + b + "--\r\n", "1"},
		{"folded header after a delimiter padded with white space",
			b + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" + b + strings.Repeat(" ", 2000) + "\r\nContent-Disposition: form-data; name=\"b\"\r\nX-A: 1\r\n\t2\r\n\r\n2\r\n" + b + "--\r\n", "1"},
		{"no folding",
			b + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" + b + "--\r\n", ""},
		{"indented content line is not a header",
			b + "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n line one\r\n  line two\r\n" + b + "--\r\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := corazawaf.NewTransactionVariables()
			_ = multipartProcessor(t).ProcessRequest(strings.NewReader(tt.body), v, plugintypes.BodyProcessorOptions{
				Mime: "multipart/form-data; boundary=XB",
			})
			if have := v.MultipartStrictError().Get(); have != tt.want {
				t.Errorf("MULTIPART_STRICT_ERROR: want %q, have %q", tt.want, have)
			}
		})
	}
}
