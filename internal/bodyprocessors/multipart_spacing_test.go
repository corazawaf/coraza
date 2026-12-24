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

// A filename next to a parameter not written as "; name=value" is flagged,
// because regex-based parsers may read that part as a form field.
func TestMultipartLooseParamSpacing(t *testing.T) {
	if !environment.HasAccessToFS {
		t.Skip("skipping test as there is no access to the filesystem")
	}
	tests := []struct {
		name       string
		fields     string
		wantStrict bool
	}{
		{"usual spelling", `name="c"; filename="a.txt"`, false},
		{"no space behind semicolon", `name="c";filename="a.txt"`, true},
		{"trailing semicolon", `name="c"; filename="a.txt";`, true},
		{"crafted spelling", `name="c";filename="a.txt";`, true},
		{"tab behind semicolon", "name=\"c\"; \tfilename=\"a.txt\"", true},
		{"space after equals", `name="c"; filename= "a.txt"`, true},
		{"space before semicolon", `name="c" ; filename="a.txt"`, true},
		{"separators inside quoted value", `name="c"; filename=" a;b = c.txt "`, false},
		{"field with trailing semicolon", `name="c";`, false},
		{"space after equals of a field name", `name= "c"`, true},
		{"tab after equals of an unquoted field name", "name=\tc", true},
		{"non-breaking space after equals of a field name", "name=\u00a0\"c\"", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := "--X\r\nContent-Disposition: form-data; " + tc.fields + "\r\n\r\ncontent\r\n--X--\r\n"
			v := corazawaf.NewTransactionVariables()
			if err := multipartProcessor(t).ProcessRequest(strings.NewReader(payload), v, plugintypes.BodyProcessorOptions{
				Mime: "multipart/form-data; boundary=X",
			}); err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.wantStrict {
				want = "1"
			}
			if got := v.MultipartStrictError().Get(); got != want {
				t.Errorf("MULTIPART_STRICT_ERROR = %q, want %q", got, want)
			}
		})
	}
}
