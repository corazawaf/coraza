// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package http

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (failingBody) Close() error             { return nil }

func TestWrapHandlerUnbufferableBody(t *testing.T) {
	for _, engine := range []string{"On", "DetectionOnly"} {
		t.Run(engine, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(
				"SecRuleEngine " + engine + "\nSecRequestBodyAccess On"))
			if err != nil {
				t.Fatal(err)
			}
			called := false
			h := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
			}))
			req := httptest.NewRequest(http.MethodPost, "/", failingBody{})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if called {
				t.Error("handler was called for a request whose body could not be read")
			}
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
			}
		})
	}
}
