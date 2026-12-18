// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestBoundaryCounter(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
	}{
		{"none", "abc", 0},
		{"one", "x--B--y", 1},
		{"adjacent", "--B--B", 2},
		{"overlap is not counted twice", "---B", 1},
		{"partial at end", "ab--", 0},
	}
	for _, tt := range tests {
		for _, name := range []string{"whole", "one byte reads"} {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				var r io.Reader = strings.NewReader(tt.body)
				if name == "one byte reads" {
					r = iotest.OneByteReader(r)
				}
				c := &boundaryCounter{r: r, marker: []byte("--B")}
				if got := c.total(); got != tt.want {
					t.Errorf("count = %d, want %d", got, tt.want)
				}
			})
		}
	}
}
