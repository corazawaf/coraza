// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"bytes"
	"io"
	"sync"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/environment"
	"github.com/corazawaf/coraza/v3/types"
)

// A reader used by another goroutine while the buffer is reset must end
// with an error -- io.EOF if it had already read the whole body,
// errBodyReaderClosed if Reset cut it short -- never a panic or a read of
// the next body.
func TestBodyBufferResetWhileReading(t *testing.T) {
	tests := map[string]types.BodyBufferOptions{
		"memory": {MemoryLimit: 1 << 20, Limit: 1 << 20},
		"file":   {MemoryLimit: 16, Limit: 1 << 20},
	}
	body := bytes.Repeat([]byte("a"), 4096)
	for name, opts := range tests {
		t.Run(name, func(t *testing.T) {
			if name == "file" && !environment.HasAccessToFS {
				t.Skip("no file system access")
			}
			opts.TmpPath = t.TempDir()
			br := NewBodyBuffer(opts)
			for i := 0; i < 2000; i++ {
				if _, err := br.Write(body); err != nil {
					t.Fatal(err)
				}
				r, _ := br.Reader()
				started := make(chan struct{})
				var wg sync.WaitGroup
				for g := 0; g < 3; g++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						b := make([]byte, 1)
						started <- struct{}{}
						for {
							if _, err := r.Read(b); err != nil {
								return
							}
						}
					}()
				}
				for g := 0; g < 3; g++ {
					<-started
				}
				if err := br.Reset(); err != nil {
					t.Fatal(err)
				}
				wg.Wait()
				if n, err := r.Read(make([]byte, 1)); n != 0 || (err != io.EOF && err != errBodyReaderClosed) {
					t.Fatalf("read after reset: n=%d err=%v", n, err)
				}
			}
		})
	}
}
