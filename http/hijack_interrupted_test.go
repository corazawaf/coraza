// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestHijackRefusedAfterInterruption(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRule RESPONSE_STATUS "@streq 101" "id:1001,phase:3,deny,status:403"
`))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := &countingHijackableRecorder{ResponseRecorder: httptest.NewRecorder()}
	r, _ := http.NewRequest("GET", "/ws", nil)
	wrapped, processResponse := wrap(rec, r, tx)

	wrapped.WriteHeader(http.StatusSwitchingProtocols)
	if want, have := http.StatusForbidden, rec.Code; want != have {
		t.Fatalf("unexpected status code, want %d, have %d", want, have)
	}

	conn, _, err := wrapped.(http.Hijacker).Hijack()
	if err == nil {
		t.Fatal("expected Hijack to fail after the transaction was interrupted")
	}
	if conn != nil {
		conn.Close()
		t.Fatal("expected nil conn on error")
	}
	if rec.hijackCalls != 0 {
		t.Errorf("underlying Hijack must not be called, got %d calls", rec.hijackCalls)
	}
	if err := processResponse(tx, r); err != nil {
		t.Fatalf("unexpected error from processResponse: %v", err)
	}
	if want, have := http.StatusForbidden, rec.Code; want != have {
		t.Errorf("unexpected final status code, want %d, have %d", want, have)
	}
}

// countingHijackableRecorder hands out one end of a pipe and counts the calls.
type countingHijackableRecorder struct {
	*httptest.ResponseRecorder
	hijackCalls int
}

func (h *countingHijackableRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijackCalls++
	c, _ := net.Pipe()
	return c, nil, nil
}
