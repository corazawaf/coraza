// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"io"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/environment"
	"github.com/corazawaf/coraza/v3/types"
)

func TestBodyBufferReaderAfterReset(t *testing.T) {
	tests := map[string]struct {
		memoryLimit int64
		readBytes   int
		wantEOF     bool
	}{
		"fully read":            {memoryLimit: 16, readBytes: 10, wantEOF: true},
		"partly read":           {memoryLimit: 16, readBytes: 4, wantEOF: false},
		"unread":                {memoryLimit: 16, readBytes: 0, wantEOF: false},
		"partly read from file": {memoryLimit: 5, readBytes: 4, wantEOF: false},
		"fully read from file":  {memoryLimit: 5, readBytes: 10, wantEOF: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.memoryLimit < 10 && !environment.HasAccessToFS {
				t.Skip("skipping test as there is no access to the filesystem")
			}
			br := NewBodyBuffer(types.BodyBufferOptions{
				MemoryLimit: tc.memoryLimit,
				Limit:       64,
				TmpPath:     t.TempDir(),
			})
			if _, err := br.Write([]byte("0123456789")); err != nil {
				t.Fatal(err)
			}
			r, _ := br.Reader()
			if tc.readBytes > 0 {
				if _, err := io.ReadFull(r, make([]byte, tc.readBytes)); err != nil {
					t.Fatal(err)
				}
			}
			if err := br.Reset(); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if n, err := r.Read(make([]byte, 4)); n != 0 || err == nil || (err == io.EOF) != tc.wantEOF {
					t.Fatalf("read %d after reset: got n=%d err=%v, want io.EOF: %v", i, n, err, tc.wantEOF)
				}
			}
		})
	}
}
