// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartDelimiterDifferentialsAreFlagged(t *testing.T) {
	const b = "--XB"
	const cd = "Content-Disposition: form-data; name=\"a\"\r\n\r\n"
	tests := []struct {
		name string
		body string
		want string
	}{
		{"space before the first delimiter",
			" " + b + "\r\n" + cd + "<script>\r\n" + b + "\r\n" + cd + "hello\r\n" + b + "--\r\n", "1"},
		{"form feed after a delimiter",
			b + "\r\n" + cd + "PNG\r\n" + b + "\x0c\r\n" + cd + "<script>\r\n" + b + "\r\n" + cd + "x\r\n" + b + "--\r\n", "1"},
		{"bare LF before a delimiter",
			b + "\r\n" + cd + "PNG\n" + b + "\r\n" + cd + "<script>\r\n" + b + "--\r\n", "1"},
		{"text after a closing delimiter padded with white space",
			b + "\r\n" + cd + "1\r\n" + b + "--" + strings.Repeat(" ", 2000) + "\r\n<script>\r\n", "1"},
		{"closing delimiter first",
			b + "--\r\n" + b + "\r\n" + cd + "<script>\r\n" + b + "--\r\n", "1"},
		{"text before the first delimiter",
			"{\"q\": \"1' UNION SELECT\"}\r\n" + b + "\r\n" + cd + "x\r\n" + b + "--\r\n", "1"},
		{"well formed CRLF",
			b + "\r\n" + cd + "1\r\n" + b + "\r\n" + cd + "2\r\n" + b + "--\r\n", ""},
		{"well formed LF only",
			b + "\n" + cd[:len(cd)-4] + "\n\n1\n" + b + "--\n", ""},
		{"bare LF inside content",
			b + "\r\n" + cd + "line1\nline2\r\n" + b + "--\r\n", ""},
		{"trailing space after a delimiter",
			b + " \r\n" + cd + "1\r\n" + b + "-- \r\n", ""},
		{"blank lines after the closing delimiter",
			b + "\r\n" + cd + "1\r\n" + b + "--\r\n\r\n", ""},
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
