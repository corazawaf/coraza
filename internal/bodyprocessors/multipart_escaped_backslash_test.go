// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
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
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := "--X\r\nContent-Disposition: " + tc.cd + "\r\n\r\ndata\r\n--X--\r\n"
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
