// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"bufio"
	"bytes"
	"crypto/fips140"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

func TestWriteHeader(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransaction()
	req, _ := http.NewRequest("GET", "", nil)
	res := httptest.NewRecorder()
	rw, responseProcessor := wrap(res, req, tx)
	rw.WriteHeader(204)
	rw.WriteHeader(205)
	// although we called WriteHeader, status code should be applied until
	// responseProcessor is called.
	if unwanted, have := 204, res.Code; unwanted == have {
		t.Errorf("unexpected status code %d", have)
	}

	err = responseProcessor(tx, req)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	// although we called a second time with 205, status code should remain the first
	// value.
	if want, have := 204, res.Code; want != have {
		t.Errorf("unexpected status code, want %d, have %d", want, have)
	}
}

func TestWrite(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransaction()
	req, _ := http.NewRequest("GET", "", nil)
	res := httptest.NewRecorder()

	rw, responseProcessor := wrap(res, req, tx)
	_, err = rw.Write([]byte("hello"))
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	_, err = rw.Write([]byte("world"))
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	err = responseProcessor(tx, req)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	if want, have := 200, res.Code; want != have {
		t.Errorf("unexpected status code, want %d, have %d", want, have)
	}
}

func TestWriteWithWriteHeader(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransaction()
	req, _ := http.NewRequest("GET", "", nil)
	res := httptest.NewRecorder()

	rw, responseProcessor := wrap(res, req, tx)
	rw.WriteHeader(201)
	// although we called WriteHeader, status code should be applied until
	// responseProcessor is called.
	if unwanted, have := 201, res.Code; unwanted == have {
		t.Errorf("unexpected status code %d", have)
	}

	_, err = rw.Write([]byte("hello"))
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	_, err = rw.Write([]byte("world"))
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	err = responseProcessor(tx, req)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	if want, have := 201, res.Code; want != have {
		t.Errorf("unexpected status code, want %d, have %d", want, have)
	}
}

func TestFlush(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("WriteHeader before Flush", func(t *testing.T) {
		tx := waf.NewTransaction()
		req, _ := http.NewRequest("GET", "", nil)
		res := httptest.NewRecorder()
		rw, responseProcessor := wrap(res, req, tx)
		rw.WriteHeader(204)
		rw.(http.Flusher).Flush()
		// although we called WriteHeader, status code should be applied until
		// responseProcessor is called.
		if unwanted, have := 204, res.Code; unwanted == have {
			t.Errorf("unexpected status code %d", have)
		}

		err = responseProcessor(tx, req)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}

		if want, have := 204, res.Code; want != have {
			t.Errorf("unexpected status code, want %d, have %d", want, have)
		}
	})

	t.Run("Flush before WriteHeader", func(t *testing.T) {
		tx := waf.NewTransaction()
		req, _ := http.NewRequest("GET", "", nil)
		res := httptest.NewRecorder()
		rw, responseProcessor := wrap(res, req, tx)
		rw.(http.Flusher).Flush()
		rw.WriteHeader(204)

		if want, have := 200, res.Code; want != have {
			t.Errorf("unexpected status code, want %d, have %d", want, have)
		}

		err = responseProcessor(tx, req)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}

		if want, have := 200, res.Code; want != have {
			t.Errorf("unexpected status code, want %d, have %d", want, have)
		}
	})
}

type testReaderFrom struct {
	io.Writer
}

func (x *testReaderFrom) ReadFrom(r io.Reader) (n int64, err error) {
	return io.Copy(x, r)
}

func TestReadFrom(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransaction()
	req, _ := http.NewRequest("GET", "", nil)
	res := httptest.NewRecorder()

	type responseWriter interface {
		http.ResponseWriter
		http.Flusher
	}

	resWithReaderFrom := struct {
		responseWriter
		io.ReaderFrom
	}{
		res,
		&testReaderFrom{res},
	}

	rw, responseProcessor := wrap(resWithReaderFrom, req, tx)
	rw.WriteHeader(201)
	// although we called WriteHeader, status code should be applied until
	// responseProcessor is called.
	if unwanted, have := 201, res.Code; unwanted == have {
		t.Errorf("unexpected status code %d", have)
	}

	_, err = rw.(io.ReaderFrom).ReadFrom(bytes.NewBuffer([]byte("hello world")))
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	_, err = rw.(io.ReaderFrom).ReadFrom(struct{ io.Reader }{bytes.NewBuffer([]byte("hello world"))})
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	err = responseProcessor(tx, req)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}

	if want, have := 201, res.Code; want != have {
		t.Errorf("unexpected status code, want %d, have %d", want, have)
	}
}

type testPusher struct{}

func (x *testPusher) Push(string, *http.PushOptions) error {
	return nil
}

type testHijacker struct{}

func (x *testHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, nil
}

func TestInterface(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransaction()
	req, _ := http.NewRequest("GET", "", nil)
	res := httptest.NewRecorder()

	t.Run("default", func(t *testing.T) {
		rw, _ := wrap(struct {
			http.ResponseWriter
		}{
			res,
		}, req, tx)

		_, ok := rw.(http.Pusher)
		if ok {
			t.Errorf("expected the wrapped ResponseWriter to not implement http.Pusher")
		}

		_, ok = rw.(http.Hijacker)
		if ok {
			t.Errorf("expected the wrapped ResponseWriter to not implement http.Hijacker")
		}
	})

	t.Run("http.Pusher", func(t *testing.T) {
		rw, _ := wrap(struct {
			http.ResponseWriter
			http.Pusher
		}{
			res,
			&testPusher{},
		}, req, tx)

		_, ok := rw.(http.Pusher)
		if !ok {
			t.Errorf("expected the wrapped ResponseWriter to implement http.Pusher")
		}

		_, ok = rw.(http.Hijacker)
		if ok {
			t.Errorf("expected the wrapped ResponseWriter to not implement http.Hijacker")
		}
	})

	t.Run("http.Hijacker", func(t *testing.T) {
		rw, _ := wrap(struct {
			http.ResponseWriter
			http.Hijacker
		}{
			res,
			&testHijacker{},
		}, req, tx)

		_, ok := rw.(http.Hijacker)
		if !ok {
			t.Errorf("expected the wrapped ResponseWriter to implement http.Hijacker")
		}

		_, ok = rw.(http.Pusher)
		if ok {
			t.Errorf("expected the wrapped ResponseWriter to not implement http.Pusher")
		}
	})

	t.Run("http.Hijacker and http.Pusher", func(t *testing.T) {
		rw, _ := wrap(struct {
			http.ResponseWriter
			http.Hijacker
			http.Pusher
		}{
			res,
			&testHijacker{},
			&testPusher{},
		}, req, tx)

		_, ok := rw.(http.Hijacker)
		if !ok {
			t.Errorf("expected the wrapped ResponseWriter to implement http.Hijacker")
		}

		_, ok = rw.(http.Pusher)
		if !ok {
			t.Errorf("expected the wrapped ResponseWriter to implement http.Pusher")
		}
	})
}

// hijackableRecorder extends httptest.ResponseRecorder with http.Hijacker support
// to simulate what a real HTTP server connection provides.
type hijackableRecorder struct {
	*httptest.ResponseRecorder
	hijacked bool
}

func (h *hijackableRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	// Return a pipe-based connection to simulate a hijacked connection.
	server, client := net.Pipe()
	rw := bufio.NewReadWriter(bufio.NewReader(client), bufio.NewWriter(client))
	// Tests only interact with the client end of the pipe; the server end is
	// never read from or written to, so close it immediately in a goroutine to
	// avoid blocking (net.Pipe writes block until the other side reads).
	go server.Close()
	return client, rw, nil
}

func newHijackableRecorder() *hijackableRecorder {
	return &hijackableRecorder{ResponseRecorder: httptest.NewRecorder()}
}

// failingHijackableRecorder is a recorder whose Hijack always returns an error.
type failingHijackableRecorder struct {
	*httptest.ResponseRecorder
}

func (h *failingHijackableRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, fmt.Errorf("hijack not supported")
}

func TestWebSocketUpgradeFlushesHeaders(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On"))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := newHijackableRecorder()
	r, _ := http.NewRequest("GET", "/ws", nil)

	wrapped, _ := wrap(rec, r, tx)

	// Simulate a WebSocket upgrade response
	wrapped.Header().Set("Upgrade", "websocket")
	wrapped.Header().Set("Connection", "Upgrade")
	wrapped.WriteHeader(http.StatusSwitchingProtocols)

	// The 101 status should have been flushed to the underlying writer immediately
	if want, have := http.StatusSwitchingProtocols, rec.Code; want != have {
		t.Errorf("expected 101 to be flushed immediately for WebSocket upgrades, got %d", have)
	}
}

func TestSuperfluousWriteHeaderIgnored(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	// Capture standard log output to verify the superfluous WriteHeader
	// message no longer leaks to Go's default logger (issue #1351).
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	tx := waf.NewTransaction()
	defer tx.Close()
	req, _ := http.NewRequest("GET", "/test", nil)
	res := httptest.NewRecorder()
	rw, responseProcessor := wrap(res, req, tx)

	// Set a response header before the first WriteHeader
	rw.Header().Set("X-Custom", "first")
	rw.WriteHeader(200)

	// Change the header and call WriteHeader again (superfluous)
	rw.Header().Set("X-Custom", "second")
	rw.WriteHeader(201)

	err = responseProcessor(tx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Status should remain from the first call
	if want, have := 200, res.Code; want != have {
		t.Errorf("expected status %d, got %d", want, have)
	}

	// The superfluous WriteHeader warning must not appear in Go's standard
	// log output — it should only go through the transaction's debug logger.
	if strings.Contains(logBuf.String(), "superfluous") {
		t.Error("superfluous WriteHeader message leaked to standard log output")
	}
}

func TestWriteHeaderSetsHeadersBeforeInterruptionCheck(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(`
			SecRuleEngine On
			SecRule RESPONSE_HEADERS:X-Block "@streq true" "id:1,phase:3,deny,status:403"
		`))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("matching header triggers interruption", func(t *testing.T) {
		tx := waf.NewTransaction()
		defer tx.Close()
		req, _ := http.NewRequest("GET", "/test", nil)
		res := httptest.NewRecorder()
		rw, _ := wrap(res, req, tx)

		// Set a response header that will trigger a phase 3 rule
		rw.Header().Set("X-Block", "true")
		rw.WriteHeader(200)

		// The transaction should be interrupted because the header was captured
		// before ProcessResponseHeaders ran (wroteHeader is set early)
		if !tx.IsInterrupted() {
			t.Error("expected transaction to be interrupted by phase 3 rule")
		}
	})

	t.Run("non-matching header does not trigger interruption", func(t *testing.T) {
		tx := waf.NewTransaction()
		defer tx.Close()
		req, _ := http.NewRequest("GET", "/test", nil)
		res := httptest.NewRecorder()
		rw, _ := wrap(res, req, tx)

		rw.Header().Set("X-Block", "false")
		rw.WriteHeader(200)

		if tx.IsInterrupted() {
			t.Error("expected transaction not to be interrupted")
		}
	})
}

func TestWriteImplicitHeaderInterruption(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(`
			SecRuleEngine On
			SecResponseBodyAccess On
			SecResponseBodyMimeType text/html
			SecRule RESPONSE_HEADERS:X-Block "@streq true" "id:1,phase:3,deny,status:403"
		`))
	if err != nil {
		t.Fatal(err)
	}

	for name, contentType := range map[string]string{
		"buffered":        "text/html",
		"unbuffered":      "application/json",
		"no content type": "",
	} {
		t.Run(name, func(t *testing.T) {
			handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if contentType != "" {
					w.Header().Set("Content-Type", contentType)
				}
				w.Header().Set("X-Block", "true")
				_, _ = w.Write([]byte("secret"))
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
			if got, want := rec.Code, http.StatusForbidden; got != want {
				t.Errorf("unexpected status code, got=%d, want=%d", got, want)
			}
			if rec.Body.Len() != 0 {
				t.Errorf("response body leaked after interruption: %q", rec.Body.String())
			}
		})
	}
}

func TestHijackTrackerSetsIsHijacked(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On"))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := newHijackableRecorder()
	r, _ := http.NewRequest("GET", "/ws", nil)

	wrapped, processResponse := wrap(rec, r, tx)

	hijacker, ok := wrapped.(http.Hijacker)
	if !ok {
		t.Fatal("expected wrapped writer to implement http.Hijacker")
	}

	conn, _, err := hijacker.Hijack()
	if err != nil {
		t.Fatalf("unexpected error from Hijack: %v", err)
	}
	defer conn.Close()

	if !rec.hijacked {
		t.Error("expected underlying writer's Hijack to have been called")
	}

	// Prime with a sentinel so that a stray WriteHeader(200) is distinguishable
	// from the recorder's default Code value of 200.
	rec.Code = 0

	// Verify that the hijack tracking flag causes the response processor
	// to skip writing to the now-hijacked connection.
	if err := processResponse(tx, r); err != nil {
		t.Errorf("expected processResponse to be a no-op after hijack, got: %v", err)
	}

	// Code must remain the sentinel and Body must stay empty: any change proves
	// that WriteHeader or Write was called on the hijacked connection.
	if rec.Code != 0 || rec.Body.Len() != 0 {
		t.Errorf("expected no writes to the hijacked connection, got code %d and body length %d", rec.Code, rec.Body.Len())
	}
}

func TestResponseProcessorSkipsOnHijackedConnection(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecResponseBodyAccess On
		SecResponseBodyMimeType text/plain
	`))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := newHijackableRecorder()
	r, _ := http.NewRequest("GET", "/ws", nil)

	wrapped, processResponse := wrap(rec, r, tx)

	// Simulate WebSocket upgrade
	wrapped.Header().Set("Upgrade", "websocket")
	wrapped.Header().Set("Connection", "Upgrade")
	wrapped.WriteHeader(http.StatusSwitchingProtocols)

	// Hijack the connection
	hijacker := wrapped.(http.Hijacker)
	conn, _, err := hijacker.Hijack()
	if err != nil {
		t.Fatalf("unexpected error from Hijack: %v", err)
	}
	defer conn.Close()

	// Prime with a sentinel so that a stray WriteHeader(200) is distinguishable
	// from the recorder's default Code value of 200.
	rec.Code = 0

	// processResponse should return nil without attempting to write to the hijacked connection.
	if err := processResponse(tx, r); err != nil {
		t.Errorf("processResponse should not error on hijacked connection, got: %v", err)
	}

	// Code must remain the sentinel and Body must stay empty: any change proves
	// that WriteHeader or Write was called on the hijacked connection.
	if rec.Code != 0 || rec.Body.Len() != 0 {
		t.Errorf("expected no writes to the hijacked connection, got code %d and body length %d", rec.Code, rec.Body.Len())
	}
}

func TestWebSocketUpgradeDetectionOnly(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine DetectionOnly"))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := newHijackableRecorder()
	r, _ := http.NewRequest("GET", "/ws", nil)

	wrapped, processResponse := wrap(rec, r, tx)

	// Simulate WebSocket upgrade
	wrapped.Header().Set("Upgrade", "websocket")
	wrapped.Header().Set("Connection", "Upgrade")
	wrapped.WriteHeader(http.StatusSwitchingProtocols)

	if want, have := http.StatusSwitchingProtocols, rec.Code; want != have {
		t.Errorf("expected 101 to be flushed even in DetectionOnly mode, got %d", have)
	}

	// Hijack
	hijacker := wrapped.(http.Hijacker)
	conn, _, err := hijacker.Hijack()
	if err != nil {
		t.Fatalf("unexpected error from Hijack: %v", err)
	}
	defer conn.Close()

	if err := processResponse(tx, r); err != nil {
		t.Errorf("processResponse should succeed for WebSocket in DetectionOnly mode, got: %v", err)
	}
}

func TestRegularRequestStillProcessesResponseBody(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecResponseBodyAccess On
		SecResponseBodyMimeType text/plain
		SecRule RESPONSE_BODY "blocked-content" "id:100,phase:4,deny,status:403"
	`))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := httptest.NewRecorder()
	r, _ := http.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:12345"

	// Process request phases so the transaction is in the right state
	tx.ProcessConnection("127.0.0.1", 12345, "", 0)
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}

	wrapped, processResponse := wrap(rec, r, tx)

	wrapped.Header().Set("Content-Type", "text/plain")
	wrapped.WriteHeader(http.StatusOK)
	if _, err := wrapped.Write([]byte("blocked-content")); err != nil {
		t.Fatalf("unexpected write error: %v", err)
	}

	if err := processResponse(tx, r); err != nil {
		t.Fatalf("unexpected error from processResponse: %v", err)
	}

	// The phase 4 rule should have triggered an interruption, resulting in a 403
	if want, have := http.StatusForbidden, rec.Code; want != have {
		t.Errorf("expected status %d from response body rule, got %d", want, have)
	}
}

// skipIfFIPS skips tests whose handler performs a WebSocket handshake. RFC 6455 §4.2.2 mandates
// SHA-1, which crypto/sha1 refuses under GODEBUG=fips140=only.
func skipIfFIPS(t *testing.T) {
	t.Helper()
	if fips140.Enabled() {
		t.Skip("WebSocket handshake requires SHA-1, unavailable in FIPS 140-3 mode")
	}
}

// TestWAFNotBypassedAfterWebSocketUpgrade verifies that a WebSocket upgrade
// on one connection does not cause the WAF to skip inspection of subsequent
// regular HTTP requests. Each request must get its own transaction.
func TestWAFNotBypassedAfterWebSocketUpgrade(t *testing.T) {
	skipIfFIPS(t)

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecRule ARGS:attack "evil" "id:1,phase:1,deny,status:403"
	`))
	if err != nil {
		t.Fatal(err)
	}

	handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "OK")
			return
		}
		// Perform a true WebSocket upgrade via Hijack so the isHijacked path
		// in the WAF interceptor is exercised end-to-end.
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "server does not support hijack", http.StatusInternalServerError)
			return
		}
		key := r.Header.Get("Sec-Websocket-Key")
		conn, brw, err := hijacker.Hijack()
		if err != nil {
			return
		}
		accept := wsComputeAccept(key)
		_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		_ = brw.Flush()
		// Run an echo loop in a goroutine: read one frame and echo it back.
		go wsEchoOneFrame(conn, brw)
	}))

	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	// Step 1: Perform a real WebSocket upgrade using a raw TCP connection so
	// the Hijack()/isHijacked path in the WAF interceptor is exercised.
	wsConn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer wsConn.Close()
	if err := wsConn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline failed: %v", err)
	}

	const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="
	_, err = fmt.Fprintf(wsConn,
		"GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		ts.Listener.Addr().String(), wsKey,
	)
	if err != nil {
		t.Fatalf("write upgrade request failed: %v", err)
	}

	brWS := bufio.NewReader(wsConn)
	// Read the status line and consume headers until the blank line.
	statusLine, err := brWS.ReadString('\n')
	if err != nil {
		t.Fatalf("read upgrade status line failed: %v", err)
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 101") {
		t.Fatalf("expected 101 Switching Protocols, got: %s", statusLine)
	}
	for {
		line, err := brWS.ReadString('\n')
		if err != nil {
			t.Fatalf("read upgrade header failed: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// Send a masked WebSocket text frame and verify the echo to confirm the
	// middleware did not corrupt the stream.
	msg := []byte("ping")
	if _, err := wsConn.Write(wsBuildMaskedFrame(msg)); err != nil {
		t.Fatalf("write ws frame failed: %v", err)
	}
	echoed, err := wsReadFrame(brWS)
	if err != nil {
		t.Fatalf("read ws echo frame failed: %v", err)
	}
	if !bytes.Equal(echoed, msg) {
		t.Errorf("websocket echo mismatch: got %q, want %q", echoed, msg)
	}
	// Clear the deadline so the idle connection does not expire while Steps 2/3 run.
	// wsConn stays open; defer wsConn.Close() (above) will close it after Steps 2/3.
	_ = wsConn.SetDeadline(time.Time{})

	// Step 2: Send a regular request with a malicious payload — must be blocked
	resBlocked, err := http.Get(ts.URL + "/?attack=evil")
	if err != nil {
		t.Fatalf("regular request failed: %v", err)
	}
	resBlocked.Body.Close()

	if want, have := http.StatusForbidden, resBlocked.StatusCode; want != have {
		t.Errorf("WAF bypass: malicious request after WebSocket upgrade was not blocked, got status %d, want %d", have, want)
	}

	// Step 3: Verify a benign request still passes
	resOK, err := http.Get(ts.URL + "/?attack=benign")
	if err != nil {
		t.Fatalf("benign request failed: %v", err)
	}
	resOK.Body.Close()

	if want, have := http.StatusOK, resOK.StatusCode; want != have {
		t.Errorf("benign request after WebSocket upgrade was unexpectedly blocked, got status %d, want %d", have, want)
	}
}

func TestHijackTrackerErrorPath(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On"))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := &failingHijackableRecorder{ResponseRecorder: httptest.NewRecorder()}
	r, _ := http.NewRequest("GET", "/ws", nil)

	wrapped, processResponse := wrap(rec, r, tx)

	hijacker, ok := wrapped.(http.Hijacker)
	if !ok {
		t.Fatal("expected wrapped writer to implement http.Hijacker")
	}

	conn, _, err := hijacker.Hijack()
	if err == nil {
		t.Fatal("expected error from Hijack, got nil")
	}
	if conn != nil {
		conn.Close()
		t.Fatal("expected nil conn on error")
	}

	// A failed Hijack must not set isHijacked=true. Verify by running
	// processResponse: if the flag were mistakenly set, processResponse would
	// be a no-op and rec.Code would stay at the sentinel value of 0.
	rec.Code = 0
	if err := processResponse(tx, r); err != nil {
		t.Fatalf("unexpected error from processResponse after failed Hijack: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("processResponse was a no-op after failed Hijack (isHijacked incorrectly set): got code %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestNonWebSocketWriteHeaderWithHijackableWriter(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On"))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()

	rec := newHijackableRecorder()
	r, _ := http.NewRequest("GET", "/regular", nil)

	wrapped, processResponse := wrap(rec, r, tx)

	// Use a non-default status so the recorder's initial Code=200 cannot be
	// mistaken for a written status. Prime the recorder with a sentinel first.
	rec.Code = 0
	// StatusCreated exercises the false branch of the StatusSwitchingProtocols
	// check; the interceptor must buffer the status, not flush it immediately.
	wrapped.WriteHeader(http.StatusCreated)

	// The non-101 path must defer the flush to processResponse: rec.Code must
	// still be the sentinel here.
	if rec.Code != 0 {
		t.Errorf("expected status to be buffered before processResponse, got rec.Code=%d", rec.Code)
	}

	if err := processResponse(tx, r); err != nil {
		t.Fatalf("unexpected error from processResponse: %v", err)
	}

	if want, have := http.StatusCreated, rec.Code; want != have {
		t.Errorf("expected status %d after processResponse, got %d", want, have)
	}
}

func TestResponseBody(t *testing.T) {
	const (
		contentWithoutDataLeak    = "No data leak"
		contentWithDataLeak       = "data leak: SQL Error!!"
		limitActionReject         = "Reject"
		limitActionProcessPartial = "ProcessPartial"
	)
	testCases := []struct {
		name                      string
		content                   string
		responseBodyRelativeLimit int
		responseBodyLimitAction   string
		expectedStatusCode        int
	}{
		{
			name:                      "OneByteLongerThanLimitAndRejects",
			content:                   contentWithoutDataLeak,
			responseBodyRelativeLimit: -1,
			responseBodyLimitAction:   limitActionReject,
			expectedStatusCode:        http.StatusInternalServerError, // used to be StatusRequestEntityTooLarge, see https://github.com/corazawaf/coraza/pull/1379
		},
		{
			name:                      "JustEqualToLimitAndAccepts",
			content:                   contentWithoutDataLeak,
			responseBodyRelativeLimit: 0,
			responseBodyLimitAction:   limitActionReject,
			// NOTE: According to https://coraza.io/docs/seclang/directives/#secresponsebodylimit
			// expectedStatusCode should be http.StatusOK, but actually it is http.StatusInternalServerError.
			// Coraza should be fixed.
			expectedStatusCode: http.StatusInternalServerError,
		},
		{
			name:                      "OneByteShorterThanLimitAndAccepts",
			content:                   contentWithoutDataLeak,
			responseBodyRelativeLimit: 1,
			responseBodyLimitAction:   limitActionReject,
			expectedStatusCode:        http.StatusOK,
		},
		{
			name:                      "DataLeakAndRejects",
			content:                   contentWithDataLeak,
			responseBodyRelativeLimit: 1,
			responseBodyLimitAction:   limitActionReject,
			expectedStatusCode:        http.StatusForbidden,
		},
		{
			name:                      "LimitReachedNoDataLeakPartialProcessing",
			content:                   contentWithoutDataLeak,
			responseBodyRelativeLimit: -3,
			responseBodyLimitAction:   limitActionProcessPartial,
			expectedStatusCode:        http.StatusOK,
		},
		{
			name:                      "DataLeakFoundInPartialProcessing",
			content:                   contentWithDataLeak,
			responseBodyRelativeLimit: -2,
			responseBodyLimitAction:   limitActionProcessPartial,
			expectedStatusCode:        http.StatusForbidden,
		},
		{
			name:                      "DataLeakAroundLimitPartialProcessing",
			content:                   contentWithDataLeak,
			responseBodyRelativeLimit: -3,
			responseBodyLimitAction:   limitActionProcessPartial,
			expectedStatusCode:        http.StatusOK,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			bodyLenThird := len(testCase.content) / 3
			bodyChunks := map[string][]string{
				"BodyInOneShot":     {testCase.content},
				"BodyInThreeChunks": {testCase.content[0:bodyLenThird], testCase.content[bodyLenThird : 2*bodyLenThird], testCase.content[2*bodyLenThird:]},
			}

			for name, chunks := range bodyChunks {
				t.Run(name, func(t *testing.T) {
					directives := fmt.Sprintf(`
						SecRuleEngine On
						SecResponseBodyAccess On
						SecResponseBodyMimeType text/plain
						SecResponseBodyLimit %d
						SecResponseBodyLimitAction %s
						SecRule RESPONSE_BODY "SQL Error" "id:100,phase:4,deny"
					`, len(testCase.content)+testCase.responseBodyRelativeLimit, testCase.responseBodyLimitAction)

					waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
					if err != nil {
						t.Fatal(err)
					}

					handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if len(chunks) == 1 {
							w.Header().Set("Content-Length", strconv.Itoa(len(testCase.content)))
						}
						w.Header().Set("Content-Type", "text/plain")
						for _, chunk := range chunks {
							if n, err := fmt.Fprint(w, chunk); err != nil {
								t.Logf("failed to write response: %s", err)
							} else if got, want := n, len(chunk); got != want {
								t.Errorf("written response byte count mismatch, got=%d, want=%d", got, want)
							}
							if f, ok := w.(http.Flusher); ok && len(chunks) > 1 {
								f.Flush()
							}
						}
					}))

					ts := httptest.NewServer(handler)
					t.Cleanup(ts.Close)

					res, err := http.Get(ts.URL)
					if err != nil {
						t.Fatalf("unexpected error performing request: %v", err)
					}
					defer res.Body.Close()

					if got, want := res.StatusCode, testCase.expectedStatusCode; got != want {
						t.Errorf("unexpected status code, got=%d, want=%d", got, want)
					}

					if testCase.expectedStatusCode == http.StatusOK {
						body, err := io.ReadAll(res.Body)
						if err != nil {
							t.Fatalf("failed to read response body: %v", err)
						}
						if got, want := string(body), testCase.content; got != want {
							t.Errorf("unexpected response body, got=%q, want=%q", got, want)
						}
					}
				})
			}
		})
	}
}

// TestResponseBodyPhaseRunsForUnbufferedResponse checks that phase 4 rules on
// the status run even when the response body is not buffered.
func TestResponseBodyPhaseRunsForUnbufferedResponse(t *testing.T) {
	testCases := []struct {
		name        string
		contentType string
		bodyAccess  string
		explicit    bool
	}{
		{"Buffered", "text/plain", "On", true},
		{"UnbufferedMimeType", "application/json", "On", true},
		{"BodyAccessOff", "text/plain", "Off", true},
		{"UnbufferedWriteOnly", "application/json", "On", false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
				SecRuleEngine On
				SecResponseBodyAccess ` + tc.bodyAccess + `
				SecResponseBodyMimeType text/plain
				SecRule RESPONSE_STATUS "@rx ^[25]" "id:100,phase:4,deny,status:403"
			`))
			if err != nil {
				t.Fatal(err)
			}
			handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				if tc.explicit {
					w.WriteHeader(http.StatusInternalServerError)
				}
				_, _ = w.Write([]byte("{}"))
			}))
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, httptest.NewRequest("GET", "/", nil))
			if got, want := res.Code, http.StatusForbidden; got != want {
				t.Errorf("unexpected status code, got=%d, want=%d", got, want)
			}
			if got := res.Body.String(); got != "" {
				t.Errorf("unexpected response body, got=%q, want empty", got)
			}
		})
	}
}

// TestOutboundDataErrorVariable verifies the documented behavior of OUTBOUND_DATA_ERROR:
//   - ProcessPartial: the variable is set to 1 and Phase 4 rules CAN inspect it.
//   - Reject: the variable is set internally but Phase 4 rules never run because the
//     transaction is interrupted immediately; error propagation goes via the connector.
func TestOutboundDataErrorVariable(t *testing.T) {
	const body = "response body that is intentionally long"

	t.Run("ProcessPartial_phase4RuleCanMatchOutboundDataError", func(t *testing.T) {
		// SecResponseBodyLimit is set smaller than the body so OUTBOUND_DATA_ERROR is
		// set to 1. With ProcessPartial, Phase 4 rules run on the partial body, so the
		// OUTBOUND_DATA_ERROR rule can fire and deny the response.
		directives := fmt.Sprintf(`
			SecRuleEngine On
			SecResponseBodyAccess On
			SecResponseBodyMimeType text/plain
			SecResponseBodyLimit %d
			SecResponseBodyLimitAction ProcessPartial
			SecRule OUTBOUND_DATA_ERROR "@eq 1" "phase:4,id:200,t:none,deny,status:413,msg:'Response body exceeded limit'"
		`, len(body)-5)

		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
		if err != nil {
			t.Fatal(err)
		}

		handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, body)
		}))

		ts := httptest.NewServer(handler)
		t.Cleanup(ts.Close)

		res, err := http.Get(ts.URL)
		if err != nil {
			t.Fatalf("unexpected error performing request: %v", err)
		}
		res.Body.Close()

		// The phase:4 rule matched OUTBOUND_DATA_ERROR==1 and denied with 413.
		if got, want := res.StatusCode, http.StatusRequestEntityTooLarge; got != want {
			t.Errorf("expected status %d (phase:4 rule fired on OUTBOUND_DATA_ERROR), got %d", want, got)
		}
	})

	t.Run("Reject_interruptsBeforePhase4RulesRun", func(t *testing.T) {
		// With Reject mode, when the body exceeds the limit the transaction is interrupted
		// immediately. Phase 4 rules never execute, so the OUTBOUND_DATA_ERROR rule below
		// cannot fire. The connector enforces a 500 (internal server error) instead.
		directives := fmt.Sprintf(`
			SecRuleEngine On
			SecResponseBodyAccess On
			SecResponseBodyMimeType text/plain
			SecResponseBodyLimit %d
			SecResponseBodyLimitAction Reject
			SecRule OUTBOUND_DATA_ERROR "@eq 1" "phase:4,id:201,t:none,deny,status:413,msg:'Response body exceeded limit'"
		`, len(body)-5)

		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
		if err != nil {
			t.Fatal(err)
		}

		handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, body)
		}))

		ts := httptest.NewServer(handler)
		t.Cleanup(ts.Close)

		res, err := http.Get(ts.URL)
		if err != nil {
			t.Fatalf("unexpected error performing request: %v", err)
		}
		res.Body.Close()

		// 500 from the immediate interruption — not 413 from the phase:4 rule (which
		// never ran) — confirms OUTBOUND_DATA_ERROR is inaccessible to rules in Reject mode.
		if got, want := res.StatusCode, http.StatusInternalServerError; got != want {
			t.Errorf("expected status %d (Reject interruption, phase:4 rule did not run), got %d", want, got)
		}
	})
}

// TestInboundDataErrorVariable verifies the documented behavior of INBOUND_DATA_ERROR:
//   - ProcessPartial: the variable is set to 1 and Phase 2 rules CAN inspect it.
//   - Reject: the variable is set internally but Phase 2 rules never run because the
//     transaction is interrupted immediately; error propagation goes via the connector.
func TestInboundDataErrorVariable(t *testing.T) {
	const body = "request body that is intentionally long enough to exceed a small limit"

	t.Run("ProcessPartial_phase2RuleCanMatchInboundDataError", func(t *testing.T) {
		// SecRequestBodyLimit is set smaller than the body so INBOUND_DATA_ERROR is
		// set to 1. With ProcessPartial, Phase 2 rules run on the partial body, so the
		// INBOUND_DATA_ERROR rule can fire and deny the request.
		directives := fmt.Sprintf(`
			SecRuleEngine On
			SecRequestBodyAccess On
			SecRequestBodyLimit %d
			SecRequestBodyLimitAction ProcessPartial
			SecRule INBOUND_DATA_ERROR "@eq 1" "phase:2,id:202,t:none,deny,status:400,msg:'Request body exceeded limit'"
		`, len(body)-5)

		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
		if err != nil {
			t.Fatal(err)
		}

		handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		ts := httptest.NewServer(handler)
		t.Cleanup(ts.Close)

		res, err := http.Post(ts.URL, "application/x-www-form-urlencoded", bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("unexpected error performing request: %v", err)
		}
		res.Body.Close()

		// The phase:2 rule matched INBOUND_DATA_ERROR==1 and denied with 400.
		if got, want := res.StatusCode, http.StatusBadRequest; got != want {
			t.Errorf("expected status %d (phase:2 rule fired on INBOUND_DATA_ERROR), got %d", want, got)
		}
	})

	t.Run("Reject_interruptsBeforePhase2RulesRun", func(t *testing.T) {
		// With Reject mode, when the body exceeds the limit the transaction is interrupted
		// immediately. Phase 2 rules never execute, so the INBOUND_DATA_ERROR rule below
		// cannot fire. The connector enforces a 413 from the body-limit interruption instead.
		directives := fmt.Sprintf(`
			SecRuleEngine On
			SecRequestBodyAccess On
			SecRequestBodyLimit %d
			SecRequestBodyLimitAction Reject
			SecRule INBOUND_DATA_ERROR "@eq 1" "phase:2,id:203,t:none,deny,status:400,msg:'Request body exceeded limit'"
		`, len(body)-5)

		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
		if err != nil {
			t.Fatal(err)
		}

		handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		ts := httptest.NewServer(handler)
		t.Cleanup(ts.Close)

		res, err := http.Post(ts.URL, "application/x-www-form-urlencoded", bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("unexpected error performing request: %v", err)
		}
		res.Body.Close()

		// 413 from the immediate body-limit interruption — not 400 from the phase:2 rule
		// (which never ran) — confirms INBOUND_DATA_ERROR is inaccessible to rules in Reject mode.
		if got, want := res.StatusCode, http.StatusRequestEntityTooLarge; got != want {
			t.Errorf("expected status %d (Reject interruption, phase:2 rule did not run), got %d", want, got)
		}
	})
}

// wsPayloadLen16 is the RFC 6455 §5.2 marker that the next 2 bytes carry the payload length.
const wsPayloadLen16 = 126

// wsComputeAccept derives the Sec-WebSocket-Accept value from a client key (RFC 6455 §4.2.2).
func wsComputeAccept(key string) string {
	const magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	h := sha1.New()
	h.Write([]byte(key + magic))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// wsEchoOneFrame reads one WebSocket frame from brw, unmasks it, and writes it
// back as an unmasked server frame on conn. Conn lifetime is owned by the caller.
// Supports payload lengths up to 65535 bytes (2-byte extended length, n==126);
// 64-bit extended payload lengths (n==127) are not handled.
func wsEchoOneFrame(conn net.Conn, brw *bufio.ReadWriter) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(brw, header); err != nil {
		return
	}
	masked := header[1]&0x80 != 0
	n := int(header[1] & 0x7F)
	if n == wsPayloadLen16 {
		ext := make([]byte, 2)
		if _, err := io.ReadFull(brw, ext); err != nil {
			return
		}
		n = int(ext[0])<<8 | int(ext[1])
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(brw, maskKey[:]); err != nil {
			return
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(brw, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	// Echo back as an unmasked server frame preserving the opcode.
	// Encode the payload length per RFC 6455 §5.2.
	var frame []byte
	if len(payload) < wsPayloadLen16 {
		frame = []byte{header[0], byte(len(payload))}
	} else {
		n16 := uint16(len(payload))
		frame = []byte{header[0], wsPayloadLen16, byte(n16 >> 8), byte(n16)}
	}
	frame = append(frame, payload...)
	_, _ = conn.Write(frame)
}

// wsBuildMaskedFrame builds a masked WebSocket text frame for a client→server send (RFC 6455 §5.3).
// Assumes payload length < 126.
func wsBuildMaskedFrame(payload []byte) []byte {
	mask := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i%4]
	}
	frame := []byte{0x81, 0x80 | byte(len(payload))}
	frame = append(frame, mask[:]...)
	frame = append(frame, masked...)
	return frame
}

// wsReadFrame reads a single WebSocket frame from br and returns the unmasked payload.
// Supports lengths up to 65535 bytes.
func wsReadFrame(br *bufio.Reader) ([]byte, error) {
	header := make([]byte, 2)
	if _, err := io.ReadFull(br, header); err != nil {
		return nil, err
	}
	masked := header[1]&0x80 != 0
	n := int(header[1] & 0x7F)
	if n == wsPayloadLen16 {
		ext := make([]byte, 2)
		if _, err := io.ReadFull(br, ext); err != nil {
			return nil, err
		}
		n = int(ext[0])<<8 | int(ext[1])
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(br, maskKey[:]); err != nil {
			return nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return payload, nil
}

// Wire-level check of delivered headers and trailers, which a profile cannot express.
func TestHeadersSetAfterWriteHeaderAreNotSentAsHeaders(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
	}{
		{name: "BufferedBody", contentType: "text/plain", body: "hello"},
		{name: "UnbufferedBody", contentType: "application/octet-stream", body: "hello"},
		{name: "EmptyBody", contentType: "text/plain", body: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
				SecRuleEngine On
				SecResponseBodyAccess On
				SecResponseBodyMimeType text/plain
			`))
			if err != nil {
				t.Fatal(err)
			}
			handler := WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.Header().Set("Trailer", "X-Declared")
				w.WriteHeader(http.StatusOK)
				if tc.body != "" {
					_, _ = io.WriteString(w, tc.body)
				}
				w.Header().Set("X-Declared", "trailer-value")
				w.Header().Set("X-Late", "late-value")
				w.Header().Set(http.TrailerPrefix+"X-Prefixed", "prefixed-value")
			}))
			ts := httptest.NewServer(handler)
			t.Cleanup(ts.Close)

			res, err := http.Get(ts.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if _, err := io.ReadAll(res.Body); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"X-Declared", "X-Late"} {
				if v := res.Header.Get(k); v != "" {
					t.Errorf("%s sent in the header block: %q", k, v)
				}
			}
			if got, want := res.Trailer.Get("X-Declared"), "trailer-value"; got != want {
				t.Errorf("declared trailer, got=%q, want=%q", got, want)
			}
			if got, want := res.Trailer.Get("X-Prefixed"), "prefixed-value"; got != want {
				t.Errorf("prefixed trailer, got=%q, want=%q", got, want)
			}
		})
	}
}

// TestWriteAfterInterruption is a Go API contract of the response writer, not
// rules plus request, so it cannot be an engine profile.
func TestWriteAfterInterruption(t *testing.T) {
	const rows = 100000
	tests := map[string]struct {
		directives string
		handler    string // "loop", "proxy" or "panic"
		wantStatus int
		wantStop   bool
		wantPanic  bool
	}{
		"allowed response is written in full": {
			directives: `SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 1048576
SecResponseBodyLimitAction ProcessPartial`,
			handler: "loop", wantStatus: 200,
		},
		"phase 3 deny stops the writer": {
			directives: `SecRule RESPONSE_STATUS "@streq 200" "id:1,phase:3,deny,status:403"`,
			handler:    "loop", wantStatus: 403, wantStop: true,
		},
		"phase 4 deny stops the writer": {
			directives: `SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule RESPONSE_BODY "@contains row 5" "id:1,phase:4,deny,status:403"`,
			handler: "loop", wantStatus: 403, wantStop: true,
		},
		"reject stops the writer": {
			directives: `SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 1000
SecResponseBodyLimitAction Reject`,
			handler: "loop", wantStatus: 500, wantStop: true,
		},
		"reverse proxy client gets the deny status": {
			directives: `SecRule RESPONSE_STATUS "@streq 200" "id:1,phase:3,deny,status:403"`,
			handler:    "proxy", wantStatus: 403, wantStop: true,
		},
		"unrelated panic after a deny still propagates": {
			directives: `SecRule RESPONSE_STATUS "@streq 200" "id:1,phase:3,deny,status:403"`,
			handler:    "panic", wantPanic: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\n" + tc.directives))
			if err != nil {
				t.Fatal(err)
			}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				for i := 0; i < rows; i++ {
					if _, err := fmt.Fprintf(w, "row %d\n", i); err != nil {
						return
					}
				}
			}))
			defer upstream.Close()
			target, _ := url.Parse(upstream.URL)

			stopped := make(chan bool, 1)
			panicked := make(chan bool, 1)
			app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch tc.handler {
				case "proxy":
					stopped <- true
					httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
				case "panic":
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(200)
					panic("unrelated failure")
				default:
					w.Header().Set("Content-Type", "text/plain")
					for i := 0; i < rows; i++ {
						if _, err := fmt.Fprintf(w, "row %d\n", i); err != nil {
							stopped <- true
							return
						}
					}
					stopped <- false
				}
			})
			outer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if recover() != nil {
						panicked <- true
					}
				}()
				WrapHandler(waf, app).ServeHTTP(w, r)
			})
			ts := httptest.NewServer(outer)
			defer ts.Close()

			res, err := http.Get(ts.URL)
			if err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
			if tc.wantPanic {
				select {
				case <-panicked:
				case <-time.After(5 * time.Second):
					t.Fatal("expected the panic to reach the outer handler")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.StatusCode != tc.wantStatus {
				t.Errorf("status = %d, want %d", res.StatusCode, tc.wantStatus)
			}
			if tc.handler == "loop" {
				if got := <-stopped; got != tc.wantStop {
					t.Errorf("writer stopped on error = %v, want %v", got, tc.wantStop)
				}
			}
		})
	}
}
