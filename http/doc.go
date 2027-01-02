// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Package http integrates Coraza with net/http servers and provides building
// blocks for adapting other Go HTTP frameworks.
//
// For standard net/http handlers, use WrapHandler. For frameworks that do
// not wrap http.Handler directly, compose the same lifecycle from:
//
//   - ProcessRequest to run request phases 0, 1, and 2 on an *http.Request.
//   - ObtainStatusCodeFromInterruptionOrDefault to map interruptions to HTTP
//     status codes.
//   - WrapResponseWriter to intercept response phases 3 and 4 and replay the
//     buffered response body through a bound finalizer function.
//
// Callers using these building blocks own the types.Transaction lifecycle:
// check tx.IsRuleEngineOff() first to match WrapHandler, call
// tx.ProcessLogging() and tx.Close() only after request and response body
// replay finishes, and close the original req.Body (closing the replacement
// replay reader does not close it).
//
// When ObtainStatusCodeFromInterruptionOrDefault maps a request-phase
// interruption, set the headers WrapHandler sets before writing the status:
// Location to it.Data for "redirect", and Connection: close for "drop".
//
// WrapHandler and WrapResponseWriter's finalizer commit a response as soon as
// the wrapped handler returns, including 200 when the handler wrote nothing.
// Errors from handlers that return an error instead of writing (as Echo
// handlers do) must therefore be rendered through the wrapped response writer
// before finalization.
//
// Framework notes:
//
//   - Echo: wrap handlers with WrapHandler via echo.WrapMiddleware and register
//     an inner Echo middleware after it that calls c.Error(err) and returns
//     nil when next(c) returns an error, so the error response is written
//     before WrapHandler finalizes. Alternatively, run ProcessRequest on
//     c.Request(), assign WrapResponseWriter's writer to c.Response().Writer,
//     and call c.Error(err) on a handler error before calling the finalizer.
//   - Gin: run ProcessRequest on c.Request and abort with
//     ObtainStatusCodeFromInterruptionOrDefault on interruption; adapt the
//     http.ResponseWriter returned by WrapResponseWriter to gin.ResponseWriter
//     to enforce response phases 3 and 4.
//   - Fiber (fasthttp): use Fiber's net/http middleware adaptor (noting that
//     it buffers requests/responses and alters streaming semantics) or drive
//     types.Transaction directly.
package http
