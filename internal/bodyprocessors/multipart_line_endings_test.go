// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartLineEndingsFlag(t *testing.T) {
	cd := "Content-Disposition: form-data; name=\"comment\""
	tests := map[string]struct {
		body string
		want string
	}{
		"bare LF header in CRLF framing": {
			"--B\r\nX-Note: x\n" + cd + "\n\n\r\n" + cd + "\r\n\r\nv\r\n--B--\r\n", "1"},
		"LF framing, CRLF content": {
			"--B\n" + cd + "\n\nv\r\nw\n--B--\n", "1"},
		"LF framing, CRLF after closing delimiter": {
			"--B\n" + cd + "\n\nv\n--B--\n" + strings.Repeat("A", 5000) + "\r\n", "1"},
		"delimiter line with trailing blanks": {
			"--B \r\n" + cd + "\n\r\nv\r\n--B--\r\n", "1"},
		"CRLF framing, bare LF content": {
			"--B\r\n" + cd + "\r\n\r\na\nb\r\n--B--\r\n", ""},
		"LF throughout": {
			"--B\n" + cd + "\n\na\nb\n--B--\n", ""},
		"CRLF throughout": {
			"--B\r\n" + cd + "\r\n\r\nv\r\n--B--\r\n", ""},
		// Not a bare-LF/CRLF mismatch (the "--B" here isn't at a line start,
		// so lineEndings itself doesn't flag it), but boundaryCounter already
		// flags the embedded "--B" substring as an extra, ambiguous delimiter.
		"boundary text inside a content line": {
			"--B\r\n" + cd + "\r\n\r\nx --B\nstill\r\n--B--\r\n", "1"},
	}
	for name, tc := range tests {
		for _, oneByte := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/oneByte=%v", name, oneByte), func(t *testing.T) {
				v := corazawaf.NewTransactionVariables()
				var in io.Reader = strings.NewReader(tc.body)
				if oneByte {
					in = iotest.OneByteReader(in)
				}
				_ = multipartProcessor(t).ProcessRequest(in, v, plugintypes.BodyProcessorOptions{
					Mime: "multipart/form-data; boundary=B",
				})
				if got := v.MultipartStrictError().Get(); got != tc.want {
					t.Errorf("strict error = %q, want %q", got, tc.want)
				}
			})
		}
	}
}
