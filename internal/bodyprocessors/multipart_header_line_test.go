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

func TestMultipartPartHeaderLineLength(t *testing.T) {
	if !environment.HasAccessToFS {
		t.Skip("skipping test as it requires access to filesystem")
	}
	const cd = `Content-Disposition: form-data; name="comment"` + "\r\n"
	const file = `Content-Disposition: form-data; name="avatar"; filename="a.png"` + "\r\n"
	body := func(partHead, content string) string {
		return "--B\r\n" + partHead + "\r\n" + content + "\r\n--B--\r\n"
	}
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"short header line", body(cd, "x"), false},
		{"4095 byte header line", body("X-A: "+strings.Repeat("a", 4095-5-2)+"\r\n"+cd, "x"), false},
		{"4096 byte header line", body("X-A: "+strings.Repeat("a", 4096-5-2)+"\r\n"+cd, "x"), true},
		{"hidden header behind long name", body(strings.Repeat("A", 5120)+cd+file, "x"), true},
		{"hidden header behind blanks", body("X-A:"+strings.Repeat(" ", 5116)+cd+file, "x"), true},
		{"hidden header behind boundary-like name", body("--B"+strings.Repeat("A", 5117)+cd+file, "x"), true},
		{"long content line", body(cd, strings.Repeat("a", 5120)), false},
		{"long boundary-like content line", body(cd, "--B"+strings.Repeat("a", 5120)), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := corazawaf.NewTransactionVariables()
			err := multipartProcessor(t).ProcessRequest(strings.NewReader(tc.body), v, plugintypes.BodyProcessorOptions{
				Mime:        "multipart/form-data; boundary=B",
				StoragePath: t.TempDir(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := v.MultipartStrictError().Get() == "1"; got != tc.want {
				t.Errorf("strict error = %v, want %v", got, tc.want)
			}
		})
	}
}
