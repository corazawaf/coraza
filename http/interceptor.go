// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/corazawaf/coraza/v3/types"
)

// hijackerTracker wraps an http.Hijacker and tracks whether Hijack has been called.
type hijackerTracker struct {
	hijacker    http.Hijacker
	interceptor *rwInterceptor
}

// Hijack delegates to the underlying http.Hijacker and marks the interceptor
// as hijacked on success, so that response processing is skipped.
// Once the transaction is interrupted the hijack is refused.
func (h *hijackerTracker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h.interceptor.tx.IsInterrupted() {
		// The deny status is already sent and WriteHeader cannot report it,
		// so the error is how the handler learns it must stop.
		return nil, nil, errors.New("failed to hijack the connection: transaction interrupted")
	}

	conn, rw, err := h.hijacker.Hijack()
	if err != nil {
		return conn, rw, err
	}
	h.interceptor.isHijacked = true
	return conn, rw, nil
}

// rwInterceptor intercepts the ResponseWriter, so it can track response size
// and returned status code.
type rwInterceptor struct {
	w                             http.ResponseWriter
	tx                            types.Transaction
	statusCode                    int
	proto                         string
	isWriteHeaderFlush            bool
	wroteHeader                   bool
	wroteBufferedBodyToDownstream bool
	isHijacked                    bool
	allowFlushing                 bool
}

// WriteHeader records the status code to be sent right before the moment
// the body is being written.
func (i *rwInterceptor) WriteHeader(statusCode int) {
	if i.wroteHeader {
		i.tx.DebugLogger().Warn().Msg("http: superfluous response.WriteHeader call")
		return
	}

	// Interim 1xx responses (except 101) come before the final response; do not
	// record them as the status to evaluate. They are dropped, not relayed.
	if statusCode >= 100 && statusCode <= 199 && statusCode != http.StatusSwitchingProtocols {
		i.tx.DebugLogger().Debug().Int("status_code", statusCode).Msg("http: dropping informational response")
		return
	}

	i.wroteHeader = true

	for k, vv := range i.w.Header() {
		for _, v := range vv {
			i.tx.AddResponseHeader(k, v)
		}
	}

	i.statusCode = statusCode
	if it := i.tx.ProcessResponseHeaders(statusCode, i.proto); it != nil {
		i.cleanHeaders()
		i.Header().Set("Content-Length", "0")
		setInterruptionHeaders(i.Header(), it)
		i.statusCode = obtainStatusCodeFromInterruptionOrDefault(it, i.statusCode)
		i.flushWriteHeader()
		return
	}

	if !i.tx.IsResponseBodyAccessible() || !i.tx.IsResponseBodyProcessable() {
		// The body will not be buffered and nothing has been sent yet, so run
		// the response body phase now (on an empty body) and enforce its verdict.
		if it, err := i.tx.ProcessResponseBody(); err != nil {
			i.tx.DebugLogger().Error().Err(err).Msg("Failed to process response body")
		} else if it != nil {
			i.cleanHeaders()
			i.Header().Set("Content-Length", "0")
			setInterruptionHeaders(i.Header(), it)
			i.statusCode = obtainStatusCodeFromInterruptionOrDefault(it, i.statusCode)
			i.flushWriteHeader()
			return
		}
		// if the response body isn't accessible or processable we can already allow flushing
		// we need to set this flag before the first call to Flush()
		i.allowFlushing = true
	}

	// For WebSocket upgrades (101 Switching Protocols), flush the headers
	// immediately. The connection is about to be hijacked for bidirectional
	// communication and there will be no HTTP response body to process.
	if statusCode == http.StatusSwitchingProtocols {
		i.flushWriteHeader()
	}
}

// overrideWriteHeader overrides the recorded status code
func (i *rwInterceptor) overrideWriteHeader(statusCode int) {
	i.statusCode = statusCode
}

// flushWriteHeader sends the status code to the delegate writers
func (i *rwInterceptor) flushWriteHeader() {
	if !i.isWriteHeaderFlush {
		i.w.WriteHeader(i.statusCode)
		i.isWriteHeaderFlush = true
	}
}

// cleanHeaders removes all headers from the response, whatever the spelling of their keys.
func (i *rwInterceptor) cleanHeaders() {
	clear(i.w.Header())
}

// Write buffers the response body until the request body limit is reach or an
// interruption is triggered, this buffer is later used to analyse the body in
// the response processor.
// If the body isn't accessible or the mime type isn't processable, the response
// body is being written to the delegate response writer directly.
func (i *rwInterceptor) Write(b []byte) (int, error) {
	if !i.wroteHeader {
		// if no header has been wrote at this point we aim to return 200
		i.WriteHeader(http.StatusOK)
	}

	if i.tx.IsInterrupted() {
		// if there is an interruption it must be from at least phase 3 and hence
		// WriteHeader or Write should have been called and hence the status code
		// has been flushed to the delegated response writer.
		//
		// We return the number of bytes as according to the interface io.Writer
		// if we don't return an error, the number of bytes written is len(p).
		// See https://pkg.go.dev/io#Writer
		return len(b), nil
	}

	if i.tx.IsResponseBodyAccessible() && i.tx.IsResponseBodyProcessable() && !i.wroteBufferedBodyToDownstream {
		// we only buffer the response body if we are going to access
		// to it, otherwise we just send it to the response writer.
		it, n, err := i.tx.WriteResponseBody(b)
		if it != nil {
			// if there is an interruption we must clean the headers and override the status code
			i.cleanHeaders()
			i.Header().Set("Content-Length", "0")
			setInterruptionHeaders(i.Header(), it)
			i.overrideWriteHeader(obtainStatusCodeFromInterruptionOrDefault(it, i.statusCode))
			// We only flush the status code after an interruption.
			i.flushWriteHeader()
			// We return the number of bytes as according to the interface io.Writer
			// if we don't return an error, the number of bytes written is len(p).
			// See https://pkg.go.dev/io#Writer
			return len(b), nil
		}
		if err != nil || n == len(b) {
			return n, err
		}
		if err := i.writeBufferedResponseBodyToDownstream(); err != nil {
			return n, err
		}
		n2, err := i.w.Write(b[n:])
		return n + n2, err
	}

	// flush the status code before writing
	i.flushWriteHeader()

	// if response body isn't accesible or processable we write the response bytes
	// directly to the caller.
	return i.w.Write(b)
}

func (i *rwInterceptor) Header() http.Header {
	return i.w.Header()
}

func (i *rwInterceptor) ReadFrom(r io.Reader) (n int64, err error) {
	return io.Copy(struct{ io.Writer }{i}, r)
}

func (i *rwInterceptor) Flush() {
	if !i.wroteHeader {
		i.WriteHeader(http.StatusOK)
	}

	if i.allowFlushing {
		if i.isWriteHeaderFlush {
			// only propagate flush if the headers have been flushed already
			if fl, ok := i.w.(http.Flusher); ok {
				fl.Flush()
			}
		}

	}
}

func (i *rwInterceptor) writeBufferedResponseBodyToDownstream() error {
	if i.wroteBufferedBodyToDownstream {
		return nil
	}

	// we release the buffer
	reader, err := i.tx.ResponseBodyReader()
	if err != nil {
		i.overrideWriteHeader(http.StatusInternalServerError)
		i.flushWriteHeader()
		return fmt.Errorf("failed to release the response body reader: %v", err)
	}

	// this is the last opportunity we have to report the resolved status code
	// as next step is write into the response writer (triggering a 200 in the
	// response status code.)
	i.flushWriteHeader()
	if _, err := io.Copy(i.w, reader); err != nil {
		return fmt.Errorf("failed to copy the response body: %v", err)
	}

	i.wroteBufferedBodyToDownstream = true
	return nil
}

type responseWriter interface {
	http.ResponseWriter
	io.ReaderFrom
	http.Flusher
}

var _ responseWriter = (*rwInterceptor)(nil)

// wrap wraps the interceptor into a response writer that also preserves
// the http interfaces implemented by the original response writer to avoid
// the observer effect. It also returns the response processor which takes care
// of the response body copyback from the transaction buffer.
//
// Heavily inspired in https://github.com/openzipkin/zipkin-go/blob/master/middleware/http/server.go#L218
func wrap(w http.ResponseWriter, r *http.Request, tx types.Transaction) (
	http.ResponseWriter,
	func(types.Transaction, *http.Request) error,
) { // nolint:gocyclo

	i := &rwInterceptor{w: w, tx: tx, proto: r.Proto, statusCode: 200}

	responseProcessor := func(tx types.Transaction, r *http.Request) error {
		// If the connection has been hijacked (e.g. WebSocket upgrade),
		// we must not attempt to write to the response writer anymore.
		if i.isHijacked {
			return nil
		}

		// The handler returned without WriteHeader, Write or Flush: start the
		// response as Write does so phase 3 sees the headers.
		if !i.wroteHeader {
			i.WriteHeader(http.StatusOK)
		}

		// We look for interruptions triggered at phase 3 (response headers)
		// and during writing the response body. If so, response status code
		// has been sent over the flush already.
		if tx.IsInterrupted() {
			// The handler may have added trailer keys after the flush; drop them.
			i.cleanHeaders()
			return nil
		}

		if tx.IsResponseBodyAccessible() && tx.IsResponseBodyProcessable() && !i.wroteBufferedBodyToDownstream {
			if it, err := tx.ProcessResponseBody(); err != nil {
				i.overrideWriteHeader(http.StatusInternalServerError)
				i.flushWriteHeader()
				return err
			} else if it != nil {
				// if there is an interruption we must clean the headers and override the status code
				i.cleanHeaders()
				i.Header().Set("Content-Length", "0")
				setInterruptionHeaders(i.Header(), it)
				i.overrideWriteHeader(obtainStatusCodeFromInterruptionOrDefault(it, i.statusCode))
				i.flushWriteHeader()
				return nil
			}
			return i.writeBufferedResponseBodyToDownstream()
		} else {
			i.allowFlushing = true
			i.flushWriteHeader()
		}

		return nil
	}

	var (
		hijacker, isHijacker = i.w.(http.Hijacker)
		pusher, isPusher     = i.w.(http.Pusher)
	)

	switch {
	case !isHijacker && isPusher:
		return struct {
			responseWriter
			http.Pusher
		}{i, pusher}, responseProcessor
	case isHijacker && !isPusher:
		return struct {
			responseWriter
			http.Hijacker
		}{i, &hijackerTracker{hijacker: hijacker, interceptor: i}}, responseProcessor
	case isHijacker && isPusher:
		return struct {
			responseWriter
			http.Hijacker
			http.Pusher
		}{i, &hijackerTracker{hijacker: hijacker, interceptor: i}, pusher}, responseProcessor
	default:
		return struct {
			responseWriter
		}{i}, responseProcessor
	}
}
