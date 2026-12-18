// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartNestedPartStrictError(t *testing.T) {
	const disposition = "Content-Disposition: form-data; name=\"upload\"; filename=\"notes.txt\"\r\n"
	tests := []struct {
		name       string
		typeHeader string
		wantStrict bool
	}{
		{name: "no part type", typeHeader: ""},
		{name: "plain part type", typeHeader: "Content-Type: text/plain\r\n"},
		{name: "nested mixed", typeHeader: "Content-Type: multipart/mixed; boundary=inner\r\n", wantStrict: true},
		{name: "nested odd spelling", typeHeader: "Content-Type: Multipart/Mixed; Boundary=inner\r\n", wantStrict: true},
		{
			// A leading no-break space and an RFC 2231 extended boundary
			// parameter are both unusual but not themselves a header-name
			// discrepancy (see multipart_header_name_space.go for that case).
			name:       "no-break space before the type and extended boundary",
			typeHeader: "Content-Type: \u00a0multipart/mixed; boundary*=us-ascii''inner\r\n",
			wantStrict: true,
		},
		{name: "related without boundary", typeHeader: "Content-Type: multipart/related\r\n"},
		{name: "message part type", typeHeader: "Content-Type: message/rfc822\r\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := "--X\r\n" + disposition + tc.typeHeader + "\r\nbody\r\n--X--\r\n"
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
