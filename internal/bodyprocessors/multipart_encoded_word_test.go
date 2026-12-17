// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/environment"
)

func TestMultipartEncodedWordIsFlagged(t *testing.T) {
	tests := []struct {
		name       string
		disp       string
		wantStrict bool
	}{
		{"plain name", `form-data; name="id"`, false},
		{"encoded-word field name", `form-data; name="=?UTF-8?B?aWQ=?="`, true},
		{"encoded-word without terminator framing", `form-data; name="=?utf-8?q?=3Cscript=3E"`, true},
		{"encoded-word file name", `form-data; name="f"; filename="=?UTF-8?B?c2hlbGwuanNw?="`, true},
		{"encoded-word behind filename*", `form-data; name="f"; filename="=?UTF-8?B?c2hlbGwuanNw?="; filename*=utf-8''a.txt`, true},
		{"quoted-pair spelling", `form-data; name="f"; filename="=\?UTF-8?B?c2hlbGwuanNw?="`, true},
		{"question mark without a word", `form-data; name="f"; filename="a?b.jpg"`, false},
		{"opener without closer", `form-data; name="f"; filename="a=?b.jpg"`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !environment.HasAccessToFS && strings.Contains(tc.disp, "filename") {
				t.Skip("file parts need the filesystem")
			}
			payload := "--a\r\nContent-Disposition: " + tc.disp + "\r\n\r\nx\r\n--a--\r\n"
			v := corazawaf.NewTransactionVariables()
			if err := multipartProcessor(t).ProcessRequest(strings.NewReader(payload), v, plugintypes.BodyProcessorOptions{
				Mime:        "multipart/form-data; boundary=a",
				StoragePath: t.TempDir(),
			}); err != nil {
				t.Fatal(err)
			}
			if got := v.MultipartStrictError().Get() == "1"; got != tc.wantStrict {
				t.Errorf("strict error = %v, want %v", got, tc.wantStrict)
			}
		})
	}
}
