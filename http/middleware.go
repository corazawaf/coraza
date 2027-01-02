// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

// ProcessRequest populates transaction variables and runs request phases 0, 1,
// and 2 from req.
//
// The caller creates and owns tx and is responsible for calling
// tx.ProcessLogging() and tx.Close(); ProcessRequest does neither. When
// tx.IsRuleEngineOff() is true, ProcessRequest still populates transaction
// variables, so callers matching WrapHandler should check tx.IsRuleEngineOff()
// before calling ProcessRequest.
//
// If ProcessRequest returns a non-nil interruption, the caller must not invoke
// the downstream handler. If it returns a non-nil error, the caller selects the
// HTTP status code for the error response.
//
// When request body inspection is active, req.Body is replaced in place with a
// replay reader backed by tx. Callers must finish reading req.Body before
// calling tx.Close(). Closing the replacement body does not close the original
// req.Body; the caller or HTTP framework still owns closing it. Frameworks
// whose request context exposes *http.Request (such as Gin's c.Request) see
// the replaced body without reassignment.
//
// Note: This function stops after an interruption. Do not manually fill any
// request variables before calling it.
func ProcessRequest(tx types.Transaction, req *http.Request) (*types.Interruption, error) {
	var (
		client string
		cport  int
	)
	// IMPORTANT: Some http.Request.RemoteAddr implementations will not contain port or contain IPV6: [2001:db8::1]:8080
	// REMOTE_ADDR must be the bare address: no brackets around an IPv6 host, so that @ipMatch can parse it.
	if host, port, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		client = host
		cport, _ = strconv.Atoi(port)
	} else {
		client = strings.TrimSuffix(strings.TrimPrefix(req.RemoteAddr, "["), "]")
	}

	var (
		server string
		sport  int
	)
	// http.Server stores the local address in the request context; it is absent for other
	// requests (e.g. httptest) and has no host:port for unix sockets.
	if addr, ok := req.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if host, port, err := net.SplitHostPort(addr.String()); err == nil {
			server = host
			sport, _ = strconv.Atoi(port)
		}
	}

	var in *types.Interruption
	tx.ProcessConnection(client, cport, server, sport)
	uri := requestURI(req.URL)
	if req.Method == http.MethodConnect && (req.URL.Host != "" || req.URL.User != nil) {
		// Go reads a CONNECT target that does not start with "/" as "http://" + target,
		// and String() writes its authority after "//": pass the target as received.
		uri = strings.TrimPrefix(uri, "//")
	}
	tx.ProcessURI(uri, req.Method, req.Proto)
	sawHostHeader := false
	for k, vr := range req.Header {
		isHost := strings.EqualFold(k, "Host")
		// Over HTTP/2 a host field can stay in the map next to req.Host, which is added below.
		// The handler still sees the map, so values that differ from req.Host are inspected too.
		if isHost && req.Host != "" {
			for _, v := range vr {
				if v != req.Host {
					tx.AddRequestHeader(k, v)
				}
			}
			continue
		}
		if isHost {
			sawHostHeader = true
		}
		for _, v := range vr {
			tx.AddRequestHeader(k, v)
		}
	}

	// Over HTTP/1.x Host is removed from req.Header and promoted to the
	// Request.Host field, so we manually add it, unless the map already carried
	// one (e.g. an HTTP/2 host field with an empty req.Host).
	// net/http only accepts an HTTP/1.x request without Host when it is HTTP/1.0, so an
	// empty Host on HTTP/1.1 means the client sent an empty header, which is still a
	// header. HTTP/2 and HTTP/3 carry no Host header: an empty Host there means none.
	if !sawHostHeader && (req.Host != "" || (req.ProtoMajor == 1 && req.ProtoAtLeast(1, 1))) {
		tx.AddRequestHeader("Host", req.Host)
		// This connector relies on the host header (now host field) to populate
		// ServerName; SetServerName normalises it (GHSA-xw42-fxgp-mrxq).
		tx.SetServerName(req.Host)
	}

	// Transfer-Encoding header is removed by go/http
	// We manually add it to make rules relying on it work (E.g. CRS rule 920171)
	// All values must be added to allow the WAF to detect HTTP request smuggling
	// attempts (e.g. TE.TE attacks).
	for _, te := range req.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}

	in = tx.ProcessRequestHeaders()
	if in != nil {
		return in, nil
	}

	if tx.IsRequestBodyAccessible() {
		// We only do body buffering if the transaction requires request
		// body inspection, otherwise we just let the request follow its
		// regular flow.
		if req.Body != nil && req.Body != http.NoBody {
			it, _, err := tx.ReadRequestBodyFrom(req.Body)
			if err != nil {
				return nil, fmt.Errorf("failed to append request body: %s", err.Error())
			}

			if it != nil {
				return it, nil
			}

			rbr, err := tx.RequestBodyReader()
			if err != nil {
				return nil, fmt.Errorf("failed to get the request body: %s", err.Error())
			}

			// Adds all remaining bytes beyond the coraza limit to its buffer
			// It happens when the partial body has been processed and it did not trigger an interruption
			bodyReader := io.MultiReader(rbr, req.Body)
			// req.Body is transparently reinizialied with a new io.ReadCloser.
			// The http handler will be able to read it.
			req.Body = io.NopCloser(trailerDropper{bodyReader, req})

			// Reading the body to its end makes net/http store the trailer fields in req.Trailer.
			// No rule has inspected them, so they are not passed on, also when the handler
			// reads the part of the body beyond the limit.
			req.Trailer = nil
		}
	}

	return tx.ProcessRequestBody()
}

// trailerDropper clears req.Trailer when the body ends, as net/http fills it then.
type trailerDropper struct {
	io.Reader
	req *http.Request
}

func (r trailerDropper) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.req.Trailer = nil
	}
	return n, err
}

func WrapHandler(waf coraza.WAF, h http.Handler) http.Handler {
	if waf == nil {
		return h
	}

	newTX := func(*http.Request) types.Transaction {
		return waf.NewTransaction()
	}

	if ctxwaf, ok := waf.(experimental.WAFWithOptions); ok {
		newTX = func(r *http.Request) types.Transaction {
			return ctxwaf.NewTransactionWithOptions(experimental.Options{
				Context: r.Context(),
			})
		}
	}

	fn := func(w http.ResponseWriter, r *http.Request) {
		tx := newTX(r)
		defer func() {
			// We run phase 5 rules and create audit logs (if enabled)
			tx.ProcessLogging()
			// we remove temporary files and free some memory
			if err := tx.Close(); err != nil {
				tx.DebugLogger().Error().Err(err).Msg("Failed to close the transaction")
			}
		}()

		// Early return, Coraza is not going to process any rule
		if tx.IsRuleEngineOff() {
			// response writer is not going to be wrapped, but used as-is
			// to generate the response
			h.ServeHTTP(w, r)
			return
		}

		// ProcessRequest is a wrapper around ProcessConnection, ProcessURI,
		// ProcessRequestHeaders and ProcessRequestBody.
		// It fails if any of these functions returns an error and it stops on interruption.
		if it, err := ProcessRequest(tx, r); err != nil {
			tx.DebugLogger().Error().Err(err).Msg("Failed to process request")
			w.WriteHeader(http.StatusInternalServerError)
			return
		} else if it != nil {
			setInterruptionHeaders(w.Header(), it)
			w.WriteHeader(ObtainStatusCodeFromInterruptionOrDefault(it, http.StatusOK))
			return
		}

		ww, processResponse := wrap(w, r, tx)

		// We continue with the other middlewares by catching the response
		serveAfterBlock(h, ww, r)

		if err := processResponse(tx, r); err != nil {
			tx.DebugLogger().Error().Err(err).Msg("Failed to close the response")
			return
		}
	}

	return http.HandlerFunc(fn)
}

// serveAfterBlock calls the handler. A handler that aborts because a write failed
// on a blocked response (for example a reverse proxy) must not turn the block
// status into a closed connection; any other panic is passed on.
func serveAfterBlock(h http.Handler, w http.ResponseWriter, r *http.Request) {
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		if rw, ok := w.(interface{ refusedWrite() bool }); ok && rw.refusedWrite() && isBlockedWriteAbort(rec) {
			return
		}
		panic(rec)
	}()
	h.ServeHTTP(w, r)
}

func isBlockedWriteAbort(rec any) bool {
	if rec == http.ErrAbortHandler {
		return true
	}
	if err, ok := rec.(error); ok && errors.Is(err, errResponseInterrupted) {
		return true
	}
	return strings.Contains(fmt.Sprint(rec), errResponseInterrupted.Error())
}

// ObtainStatusCodeFromInterruptionOrDefault returns the HTTP status code
// derived from it for "deny", "drop", and "redirect" actions, or
// defaultStatusCode for any other action or when it is nil. For "deny" and
// "drop", a zero it.Status maps to 403; for "redirect", a zero it.Status maps
// to 302.
func ObtainStatusCodeFromInterruptionOrDefault(it *types.Interruption, defaultStatusCode int) int {
	if it == nil {
		return defaultStatusCode
	}
	switch it.Action {
	case "deny", "drop":
		statusCode := it.Status
		if statusCode == 0 {
			statusCode = 403
		}

		return statusCode
	case "redirect":
		statusCode := it.Status
		if statusCode == 0 {
			statusCode = 302
		}

		return statusCode
	}
	return defaultStatusCode
}

// setInterruptionHeaders sets Location for a redirect and asks for the connection
// to be closed for a drop.
func setInterruptionHeaders(h http.Header, it *types.Interruption) {
	switch it.Action {
	case "redirect":
		h.Set("Location", it.Data)
	case "drop":
		h.Set("Connection", "close")
	}
}

// requestURI returns the target for tx.ProcessURI, which parses it again, so it
// must lead back to the path the handler gets in u, which u.String() may not.
// It is the URL as String() writes it, but with the path as received (RawPath)
// when it is a valid encoding of Path, so client escapes are not rewritten.
func requestURI(u *url.URL) string {
	if u.OmitHost && strings.HasPrefix(u.EscapedPath(), "//") {
		// Without an authority a leading "//" would make the first segment a host.
		withHost := *u
		withHost.OmitHost = false
		u = &withHost
	}
	if u.Opaque != "" || u.RawPath == "" || u.RawPath == u.EscapedPath() || unescapedPath(u.RawPath) != u.Path {
		return u.String()
	}
	c := *u
	c.RawPath = ""
	c.Path = ""
	// A raw '#' stays escaped as in String(), because ProcessURI cuts at '#'.
	rest := strings.ReplaceAll(u.RawPath, "#", "%23")
	if c.Scheme != "" && c.Host == "" && c.User == nil && strings.HasPrefix(rest, "//") {
		// String() writes the empty authority "//" only when the path is set:
		// put it back, or the first path segment would read as the host.
		rest = "//" + rest
	}
	s := c.String()
	// c.String() holds the URL without its path: insert the path before the query.
	if i := strings.IndexByte(s, '?'); i != -1 {
		return s[:i] + rest + s[i:]
	}
	return s + rest
}

func unescapedPath(raw string) string {
	p, err := url.PathUnescape(raw)
	if err != nil {
		return ""
	}
	return p
}
