// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/bodyprocessors"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func multipartLimitBody(fields int, withFile bool) string {
	var b strings.Builder
	for i := 0; i < fields; i++ {
		fmt.Fprintf(&b, "--B\r\nContent-Disposition: form-data; name=f%d\r\n\r\nv%d\r\n", i, i)
	}
	if withFile {
		b.WriteString("--B\r\nContent-Disposition: form-data; name=up; filename=a.txt\r\nContent-Type: text/plain\r\n\r\ndata\r\n")
	}
	b.WriteString("--B--\r\n")
	return b.String()
}

func TestMultipartFieldsStopAtArgumentLimit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		fields       int
		limit        int
		wantFields   int
		wantFlag     bool
		wantAllParts int
	}{
		{"over the limit", 50, 10, 10, true, 51},
		{"exactly the limit", 10, 10, 10, false, 11},
		{"under the limit", 5, 10, 5, false, 6},
		{"limit zero is no limit", 50, 0, 50, false, 51},
		{"negative limit is no limit", 50, -1, 50, false, 51},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bp, err := bodyprocessors.GetBodyProcessor("multipart")
			if err != nil {
				t.Fatal(err)
			}
			v := corazawaf.NewTransactionVariables()
			if err := bp.ProcessRequest(strings.NewReader(multipartLimitBody(tc.fields, true)), v,
				plugintypes.BodyProcessorOptions{
					Mime:          "multipart/form-data; boundary=B",
					ArgumentLimit: tc.limit,
				}); err != nil {
				t.Fatal(err)
			}
			if got := len(v.ArgsPost().FindAll()); got != tc.wantFields {
				t.Errorf("ARGS_POST entries: got %d, want %d", got, tc.wantFields)
			}
			for i := 0; i < tc.wantFields; i++ {
				if got := v.ArgsPost().Get(fmt.Sprintf("f%d", i)); len(got) != 1 || got[0] != fmt.Sprintf("v%d", i) {
					t.Errorf("field f%d: got %v", i, got)
				}
			}
			if got := v.ArgumentsLimitReached().Get() == "1"; got != tc.wantFlag {
				t.Errorf("ARGUMENTS_LIMIT_REACHED: got %v, want %v", got, tc.wantFlag)
			}
			if got := len(v.FilesNames().FindAll()); got != 1 {
				t.Errorf("FILES_NAMES: got %d, want 1", got)
			}
			if got := len(v.MultipartName().FindAll()); got != tc.wantAllParts {
				t.Errorf("MULTIPART_NAME: got %d, want %d", got, tc.wantAllParts)
			}
		})
	}
}
