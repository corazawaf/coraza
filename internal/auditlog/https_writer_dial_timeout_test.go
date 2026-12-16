// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// TestHTTPSConnectionAttemptDoesNotOutliveTimeout checks that a collector that
// never completes the connection leaves no attempt open after the write timed out.
func TestHTTPSConnectionAttemptDoesNotOutliveTimeout(t *testing.T) {
	tests := []struct {
		name string
		url  string
		// dial simulates the collector; it reports when the attempt is over
		dial func(done chan<- struct{}) func(ctx context.Context, network, addr string) (net.Conn, error)
	}{
		{
			name: "connect never completes",
			url:  "http://collector.invalid/",
			dial: func(done chan<- struct{}) func(context.Context, string, string) (net.Conn, error) {
				return func(ctx context.Context, _, _ string) (net.Conn, error) {
					<-ctx.Done()
					close(done)
					return nil, ctx.Err()
				}
			},
		},
		{
			name: "TLS handshake never answers",
			url:  "https://collector.invalid/",
			dial: func(done chan<- struct{}) func(context.Context, string, string) (net.Conn, error) {
				return func(context.Context, string, string) (net.Conn, error) {
					c, srv := net.Pipe()
					go func() {
						// the peer never answers; the attempt is over when the client closes
						buf := make([]byte, 4096)
						for {
							if _, err := srv.Read(buf); err != nil {
								close(done)
								return
							}
						}
					}()
					return c, nil
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			old := http.DefaultTransport
			http.DefaultTransport = &http.Transport{DialContext: tc.dial(done)}
			defer func() { http.DefaultTransport = old }()

			w := &httpsWriter{}
			if err := w.Init(plugintypes.AuditLogConfig{Target: tc.url, Formatter: &jsonFormatter{}}); err != nil {
				t.Fatal(err)
			}
			if err := w.Write(&Log{}); err == nil {
				t.Fatal("expected a timeout error")
			}
			select {
			case <-done:
			case <-time.After(500 * time.Millisecond):
				t.Fatal("the connection attempt is still open after the write timed out")
			}
		})
	}
}
