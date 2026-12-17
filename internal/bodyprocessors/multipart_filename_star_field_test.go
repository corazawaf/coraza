// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartFilenameStarPartReadAsFieldByGo(t *testing.T) {
	tests := []struct {
		name      string
		fields    string
		wantField bool
	}{
		{"filename* under iso-8859-1 alone", `name="comment"; filename*=iso-8859-1''notes.txt`, true},
		{"empty charset alone", `name="comment"; filename*=''notes.txt`, true},
		{"empty utf-8 filename* beside a plain filename", `name="comment"; filename="notes.txt"; filename*=utf-8''`, true},
		{"filename* under utf-8 alone", `name="comment"; filename*=utf-8''notes.txt`, false},
		{"filename* under utf-8 with a bad escape alone", `name="comment"; filename*=utf-8''notes%zz.txt`, true},
		{"plain filename", `name="comment"; filename="notes.txt"`, false},
		{"filename* under iso-8859-1 beside a plain filename", `name="comment"; filename="a.txt"; filename*=iso-8859-1''b.txt`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := "--B\r\nContent-Disposition: form-data; " + tt.fields + "\r\n\r\n<script>alert(1)</script>\r\n--B--\r\n"
			v := corazawaf.NewTransactionVariables()
			if err := multipartProcessor(t).ProcessRequest(strings.NewReader(body), v, plugintypes.BodyProcessorOptions{
				Mime:        "multipart/form-data; boundary=B",
				StoragePath: t.TempDir(),
			}); err != nil {
				t.Fatal(err)
			}
			got := v.ArgsPost().Get("comment")
			if tt.wantField && (len(got) != 1 || got[0] != "<script>alert(1)</script>") {
				t.Errorf("ARGS_POST:comment = %q, want the content", got)
			}
			if !tt.wantField && len(got) != 0 {
				t.Errorf("ARGS_POST:comment = %q, want empty", got)
			}
			if len(v.Files().FindAll()) == 0 {
				t.Error("the part is no longer listed in FILES")
			}
		})
	}
}
