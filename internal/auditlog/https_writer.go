// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// httpsTimeout bounds how long a transaction waits for the collector.
const httpsTimeout = 1 * time.Second

// httpsWriter is used to send audit logs to an HTTP(S) endpoint.
type httpsWriter struct {
	formatter plugintypes.AuditLogFormatter
	url       string
	client    *http.Client
}

func (h *httpsWriter) Init(c plugintypes.AuditLogConfig) error {
	h.formatter = c.Formatter
	h.url = c.Target
	// now we validate h.url is a valid url
	// Although the writer type is HTTPS, we allow HTTP as well
	_, err := url.Parse(h.url)
	if err != nil {
		return err
	}
	h.client = &http.Client{
		Timeout:   httpsTimeout,
		Transport: newHTTPSTransport(),
	}
	return nil
}

// newHTTPSTransport returns a copy of the default transport that gives up
// connecting after httpsTimeout. The client timeout alone does not do that:
// net/http keeps dialing after the request that needed the connection is
// canceled, so a collector that does not answer would leave one connection
// attempt behind per record for up to 30 seconds.
func newHTTPSTransport() http.RoundTripper {
	def, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	t := def.Clone()
	// DialContext is nil where net/http does not dial by itself (wasm)
	if dial := t.DialContext; dial != nil {
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, httpsTimeout)
			defer cancel()
			return dial(ctx, network, addr)
		}
	}
	t.TLSHandshakeTimeout = httpsTimeout
	return t
}

func (h *httpsWriter) Write(al plugintypes.AuditLog) error {
	body, err := h.formatter.Format(al)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Coraza+v3")
	req.Header.Set("Content-Type", h.formatter.MIME())
	res, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 || res.StatusCode < 200 {
		return fmt.Errorf("unexpected status code %d", res.StatusCode)
	}
	if _, err := io.Copy(io.Discard, res.Body); err != nil {
		// the stream failed, but the log was received, we don't return error
		// we cannot generate a log using the current api
		return nil
	}
	return nil
}

func (h *httpsWriter) Close() error {
	if h.client != nil {
		h.client.CloseIdleConnections()
	}
	return nil
}

var _ plugintypes.AuditLogWriter = (*httpsWriter)(nil)
