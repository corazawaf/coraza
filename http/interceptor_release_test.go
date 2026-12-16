// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// failingRecorder counts the bytes it is asked to write and always fails.
type failingRecorder struct {
	*httptest.ResponseRecorder
	attempted int
}

func (f *failingRecorder) Write(b []byte) (int, error) {
	f.attempted += len(b)
	return 0, net.ErrClosed
}

func TestBufferedBodyReleasedOnceWhenCopyFails(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecResponseBodyAccess On
		SecResponseBodyMimeType text/plain
		SecResponseBodyLimit 4
		SecResponseBodyLimitAction ProcessPartial
	`))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := &failingRecorder{ResponseRecorder: httptest.NewRecorder()}
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:12345"
	tx.ProcessConnection("127.0.0.1", 12345, "", 0)
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}

	wrapped, processResponse := wrap(rec, r, tx)
	wrapped.Header().Set("Content-Type", "text/plain")
	wrapped.WriteHeader(http.StatusOK)
	for _, chunk := range []string{"1234", "5", "6"} {
		_, _ = wrapped.Write([]byte(chunk))
	}
	_ = processResponse(tx, r)

	if want, have := 5, rec.attempted; want != have {
		t.Errorf("bytes attempted downstream: want %d, have %d", want, have)
	}
}
