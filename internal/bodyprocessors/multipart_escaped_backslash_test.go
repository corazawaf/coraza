// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"mime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/bodyprocessors"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartEscapedBackslashIsFlagged(t *testing.T) {
	const ctPlain = "multipart/form-data; boundary=X"
	tests := []struct {
		name string
		ct   string
		cd   string
		want bool
	}{
		{"plain field", ctPlain, `form-data; name="comment"`, false},
		{"plain upload", ctPlain, `form-data; name="comment"; filename="a.txt"`, false},
		{"escaped backslash closes a value", ctPlain, `form-data; name="comment"; x="\\"; filename="a.txt"`, true},
		{"escaped backslash and escaped quote", ctPlain, `form-data; name="comment"; filename="a\\\"b.txt"`, false},
		{"backslash in a quoted name", ctPlain, `form-data; name="i\d"`, true},
		{"backslash in a quoted filename", ctPlain, `form-data; name="id"; filename="C:\dev\a.txt"`, false},
		{"content type", `multipart/form-data; boundary=X; x="\\"; y="; boundary=B; z="`, `form-data; name="comment"`, true},
		{"braces in an unquoted name", ctPlain, `form-data; name={x}`, true},
		{"apostrophe in an unquoted boundary", "multipart/form-data; boundary=a'b", `form-data; name="comment"`, true},
		{"apostrophes around an unquoted boundary", "multipart/form-data; boundary='ab'", `form-data; name="comment"`, true},
		{"RFC 2231 look-alike unquoted boundary", "multipart/form-data; boundary=''AB", `form-data; name="comment"`, true},
		{"token character in an unquoted boundary", "multipart/form-data; boundary=a!b", `form-data; name="comment"`, true},
		{"letters, digits and +_-. unquoted", "multipart/form-data; boundary=Aa09+_-.", `form-data; name="comment"`, false},
		{"apostrophe in a quoted boundary", `multipart/form-data; boundary="a'b"`, `form-data; name="comment"`, false},
		{"RFC 2231 continuation boundary", "multipart/form-data; boundary*0=''AB", `form-data; name="comment"`, true},
		{"RFC 2231 continuation boundary, upper case", "multipart/form-data; BOUNDARY*0=''AB", `form-data; name="comment"`, true},
		{"RFC 2231 continuation boundary, quoted", `multipart/form-data; boundary*0="AB"`, `form-data; name="comment"`, true},
		{"RFC 2231 extended boundary", "multipart/form-data; boundary*=utf-8''AB", `form-data; name="comment"`, true},
		{"RFC 2231 continuation next to a plain boundary", "multipart/form-data; boundary*0=''AB; boundary=abc", `form-data; name="comment"`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, params, err := mime.ParseMediaType(tc.ct)
			if err != nil {
				t.Fatal(err)
			}
			b := params["boundary"]
			payload := "--" + b + "\r\nContent-Disposition: " + tc.cd + "\r\n\r\ndata\r\n--" + b + "--\r\n"
			v := corazawaf.NewTransactionVariables()
			mp, err := bodyprocessors.GetBodyProcessor("multipart")
			if err != nil {
				t.Fatal(err)
			}
			err = mp.ProcessRequest(strings.NewReader(payload), v, plugintypes.BodyProcessorOptions{
				Mime:        tc.ct,
				StoragePath: t.TempDir(),
			})
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.want {
				want = "1"
			}
			if got := v.MultipartStrictError().Get(); got != want {
				t.Errorf("MULTIPART_STRICT_ERROR = %q, want %q", got, want)
			}
			if got := v.MultipartInvalidQuoting().Get(); got != want {
				t.Errorf("MULTIPART_INVALID_QUOTING = %q, want %q", got, want)
			}
		})
	}
}
