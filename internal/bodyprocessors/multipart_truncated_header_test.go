// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartClosingDelimiter(t *testing.T) {
	const boundary = "XBOUNDARY"
	part := "--XBOUNDARY\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n"
	tests := []struct {
		name       string
		body       string
		partial    bool
		wantStrict bool
	}{
		{"closed body", part + "--XBOUNDARY--\r\n", false, false},
		{"closed body without final line feed", part + "--XBOUNDARY--", false, false},
		{"closed body with trailing white space", part + "--XBOUNDARY-- \t\r\n", false, false},
		// text after the closing delimiter is flagged on its own by the delimiter scanner (pr 276)
		{"closed body with an epilogue", part + "--XBOUNDARY--\r\nepilogue text\r\n", false, true},
		{"closed body with blank lines after it", part + "--XBOUNDARY--\r\n\r\n", false, false},
		{"cut inside the next part's header block", part + "--XBOUNDARY\r\nContent-Disposition: form-data; na", false, true},
		{"cut right after a boundary line", part + "--XBOUNDARY\r\n", false, true},
		{"cut by the body limit under partial processing", part + "--XBOUNDARY\r\nContent-Disposition: form-data; na", true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := corazawaf.NewTransactionVariables()
			if tt.partial {
				v.InboundDataError().(*collections.Single).Set("1")
			}
			// the processor may return an error for a cut body; only the flag is checked
			_ = multipartProcessor(t).ProcessRequest(strings.NewReader(tt.body), v, plugintypes.BodyProcessorOptions{
				Mime: "multipart/form-data; boundary=" + boundary,
			})
			if got := v.MultipartStrictError().Get() == "1"; got != tt.wantStrict {
				t.Errorf("MULTIPART_STRICT_ERROR = %v, want %v", got, tt.wantStrict)
			}
		})
	}
}
