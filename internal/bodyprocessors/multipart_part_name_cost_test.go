// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestMultipartLongPartNameManyHeadersIsCheap(t *testing.T) {
	name := strings.Repeat("\x80", 5000)
	const headers = 400
	var b strings.Builder
	b.WriteString("--B\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n")
	for i := 0; i < headers; i++ {
		fmt.Fprintf(&b, "X-H%d: v\r\n", i)
	}
	b.WriteString("\r\nbody\r\n--B--\r\n")

	v := corazawaf.NewTransactionVariables()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err := multipartProcessor(t).ProcessRequest(strings.NewReader(b.String()), v, plugintypes.BodyProcessorOptions{
		Mime: "multipart/form-data; boundary=B",
	}); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if got := len(v.MultipartPartHeaders().FindAll()); got != headers+1 {
		t.Fatalf("got %d part headers, want %d", got, headers+1)
	}
	// Lower-casing the 5,000 byte name per header builds a 15 KB string each time: over 6 MB.
	if d := after.TotalAlloc - before.TotalAlloc; d > 2<<20 {
		t.Errorf("processing allocated %d bytes", d)
	}
}
