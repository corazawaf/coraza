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
// Framework notes:
//
//   - Echo: wrap handlers with WrapHandler via echo.WrapMiddleware, or run
//     ProcessRequest on c.Request() and assign WrapResponseWriter's writer to
//     c.Response().Writer.
//   - Gin: run ProcessRequest on c.Request and abort with
//     ObtainStatusCodeFromInterruptionOrDefault on interruption; adapt the
//     http.ResponseWriter returned by WrapResponseWriter to gin.ResponseWriter
//     to enforce response phases 3 and 4.
//   - Fiber (fasthttp): use Fiber's net/http middleware adaptor (noting that
//     it buffers requests/responses and alters streaming semantics) or drive
//     types.Transaction directly.
package http
