// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// tinygo does not support net.http so this package is not needed for it
//go:build !tinygo

package http

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/seclang"
	"github.com/corazawaf/coraza/v3/types"
)

func TestProcessRequest(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://www.coraza.io/test", strings.NewReader("test=456"))
	waf, _ := coraza.NewWAF(coraza.NewWAFConfig())
	tx := waf.NewTransaction().(*corazawaf.Transaction)
	if _, err := ProcessRequest(tx, req); err != nil {
		t.Fatal(err)
	}
	if tx.Variables().RequestMethod().Get() != "POST" {
		t.Fatal("failed to set request from request object")
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProcessRequestEngineOff(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://www.coraza.io/test", strings.NewReader("test=456"))
	// TODO(jcchavezs): Shall we make RuleEngine a first class method in WAF config?
	waf, _ := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine OFF"))
	tx := waf.NewTransaction().(*corazawaf.Transaction)
	if _, err := ProcessRequest(tx, req); err != nil {
		t.Fatal(err)
	}
	if tx.Variables().RequestMethod().Get() != "POST" {
		t.Fatal("failed to set request from request object")
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProcessRequestMultipart(t *testing.T) {
	waf, _ := coraza.NewWAF(coraza.NewWAFConfig().WithRequestBodyAccess())

	tx := waf.NewTransaction()

	req := createMultipartRequest(t)

	if _, err := ProcessRequest(tx, req); err != nil {
		t.Fatal(err)
	}

	if req.Body == nil {
		t.Error("failed to process multipart request: nil body")
	}
	defer req.Body.Close()

	reader := bufio.NewReader(req.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Errorf("failed to read multipart request: %s", err.Error())
	}

	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProcessRequestTransferEncodingChunked(t *testing.T) {
	waf, _ := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(`
SecRule &REQUEST_HEADERS:Transfer-Encoding "!@eq 0" "id:1,phase:1,deny"
`))
	tx := waf.NewTransaction()

	req, _ := http.NewRequest("GET", "https://www.coraza.io/test", nil)
	req.TransferEncoding = []string{"chunked"}

	it, err := ProcessRequest(tx, req)
	if err != nil {
		t.Fatal(err)
	}
	if it == nil {
		t.Fatal("Expected interruption")
	} else if it.RuleID != 1 {
		t.Fatalf("Expected rule 1 to be triggered, got rule %d", it.RuleID)
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestProcessRequestMultipleTransferEncodings(t *testing.T) {
	// Multiple Transfer-Encoding values are a classic HTTP request smuggling vector (TE.TE attacks).
	// All values should be forwarded to the WAF.
	waf, _ := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectives(`
SecRule REQUEST_HEADERS:Transfer-Encoding "@contains identity" "id:1,phase:1,deny"
`))
	tx := waf.NewTransaction()

	req, _ := http.NewRequest("GET", "https://www.coraza.io/test", nil)
	req.TransferEncoding = []string{"chunked", "identity"}

	it, err := ProcessRequest(tx, req)
	if err != nil {
		t.Fatal(err)
	}
	if it == nil {
		t.Fatal("Expected interruption: second Transfer-Encoding value should be processed")
	} else if it.RuleID != 1 {
		t.Fatalf("Expected rule 1 to be triggered, got rule %d", it.RuleID)
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
}

func createMultipartRequest(t *testing.T) *http.Request {
	t.Helper()

	metadata := `{"name": "photo-sample.jpeg"}`
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	metadataHeader := textproto.MIMEHeader{}
	metadataHeader.Set("Content-Type", "application/json; charset=UTF-8")

	part, err := writer.CreatePart(metadataHeader)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte(metadata))

	mediaHeader := textproto.MIMEHeader{}
	mediaHeader.Set("Content-Type", "image/jpeg")

	mediaPart, err := writer.CreatePart(mediaHeader)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(mediaPart, bytes.NewReader([]byte{255, 1, 2}))

	writer.Close()

	req, err := http.NewRequest("POST", "/some", body)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Content-Length", fmt.Sprintf("%d", body.Len()))

	return req
}

// from issue https://github.com/corazawaf/coraza/issues/159 @zpeasystart
func TestChainEvaluation(t *testing.T) {
	waf := corazawaf.NewWAF()
	waf.RequestBodyAccess = true
	if err := seclang.NewParser(waf).FromString(`
	SecRule REQUEST_FILENAME "@unconditionalMatch" "id:100, phase:2, t:none, log, setvar:'tx.count=+1',chain"
		SecRule ARGS_POST:username "@unconditionalMatch" "t:none, setvar:'tx.count=+2',chain"
			SecRule ARGS_POST:password "@unconditionalMatch" "t:none, setvar:'tx.count=+3'"
	`); err != nil {
		t.Fatal(err)
	}
	if err := waf.Validate(); err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ForceRequestBodyVariable = true
	// request
	rdata := []string{
		"POST /login HTTP/1.1",
		"Accept: */*",
		"Accept-Encoding: gzip, deflate",
		"Connection: close",
		"Origin: http://test.com",
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.77 Safari/537.36",
		"Content-Type: application/x-www-form-urlencoded; charset=UTF-8",
		"Referer: http://somehost.com/login.jsp",
		"X-Requested-With: XMLHttpRequest",
		"Content-Length: 59",
		"Accept-Language: zh-CN,zh;q=0.9",
		"",
		"username=root&password=123&rememberMe=on&time=1644979180757",
	}
	data := bytes.NewBuffer([]byte(strings.Join(rdata, "\r\n")))
	req, err := http.ReadRequest(bufio.NewReader(data))
	if err != nil {
		t.Errorf("Description HTTP request parsing failed")
	}

	_, err = ProcessRequest(tx, req)
	if err != nil {
		t.Errorf("Failed to load the HTTP request")
	}

	rulesCounter := 0
	r := waf.Rules.FindByID(100)
	for r != nil {
		rulesCounter++
		r = r.Chain
	}
	if want, have := 3, rulesCounter; want != have {
		t.Errorf("failed to compile multiple chains, want: %d, have: %d", want, have)
	}

	m, err := macro.NewMacro("%{tx.count}")
	if err != nil {
		t.Fatalf("failed to initialize the macro: %v", err)
	}

	txCount, _ := strconv.Atoi(m.Expand(tx))
	if want, have := 6, txCount; want != have {
		t.Errorf("incorrect counter, want %d, have %d", want, have)
	}
}

func errLogger(t *testing.T) func(rule types.MatchedRule) {
	return func(rule types.MatchedRule) {
		t.Log(rule.ErrorLog())
	}
}

type testLogOutput struct {
	t *testing.T
}

func (l testLogOutput) Write(p []byte) (int, error) {
	l.t.Log(string(p))
	return len(p), nil
}

type httpTest struct {
	http2                   bool
	reqURI                  string
	reqBody                 string
	echoReqBody             bool
	reqBodyLimit            int
	shouldRejectOnBodyLimit bool
	respHeaders             map[string]string
	respTrailers            map[string]string
	respRawHeaders          map[string]string
	respBody                string
	expectedProto           string
	expectedStatus          int
	expectedRespHeadersKeys []string
	expectedRespBody        string
	expectedRespTrailers    map[string]string
}

var expectedNoBlockingHeaders = []string{"Content-Type", "Content-Length", "Coraza-Middleware", "Date"}

// When an interruption occur, we are expecting that no response headers are sent back to the client.
var expectedBlockingHeaders = []string{"Content-Length", "Date"}

func TestHttpServer(t *testing.T) {
	tests := map[string]httpTest{
		"no blocking": {
			reqURI:                  "/hello",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          201,
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
		},
		"no blocking HTTP/2": {
			http2:                   true,
			reqURI:                  "/hello",
			expectedProto:           "HTTP/2.0",
			expectedStatus:          201,
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
		},
		"args blocking": {
			reqURI:                  "/hello?id=0",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          403,
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
		"request body blocking": {
			reqURI:                  "/hello",
			reqBody:                 "eval('cat /etc/passwd')",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          403,
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
		"request body larger than limit (process partial)": {
			reqURI:      "/hello",
			reqBody:     "eval('cat /etc/passwd')",
			echoReqBody: true,
			// Coraza only sees eva, not eval
			reqBodyLimit:            3,
			expectedProto:           "HTTP/1.1",
			expectedStatus:          201,
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
			expectedRespBody:        "eval('cat /etc/passwd')",
		},
		"request body larger than limit (reject)": {
			reqURI:                  "/hello",
			reqBody:                 "something larger than 3",
			echoReqBody:             true,
			reqBodyLimit:            3,
			shouldRejectOnBodyLimit: true,
			expectedProto:           "HTTP/1.1",
			expectedStatus:          413,
			expectedRespHeadersKeys: expectedBlockingHeaders,
			expectedRespBody:        "",
		},
		"response headers blocking": {
			reqURI:                  "/hello",
			respHeaders:             map[string]string{"foo": "bar"},
			expectedProto:           "HTTP/1.1",
			expectedStatus:          401,
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
		"response headers blocking with non-canonical key": {
			reqURI:                  "/hello",
			respRawHeaders:          map[string]string{"foo": "bar"},
			expectedProto:           "HTTP/1.1",
			expectedStatus:          401,
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
		"response body not blocking": {
			reqURI:                  "/hello",
			respBody:                "true negative response body",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          201,
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
			expectedRespBody:        "true negative response body",
		},
		"response body blocking": {
			reqURI:                  "/hello",
			respBody:                "password=xxxx",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          403,
			expectedRespBody:        "", // blocking at response body phase means returning it empty
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
		"response headers blocking drops trailers HTTP/2": {
			http2:                   true,
			reqURI:                  "/hello",
			respHeaders:             map[string]string{"foo": "bar"},
			respTrailers:            map[string]string{"X-Debug": "secret"},
			expectedProto:           "HTTP/2.0",
			expectedStatus:          401,
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
		"trailers pass when not blocking HTTP/2": {
			http2:                   true,
			reqURI:                  "/hello",
			respTrailers:            map[string]string{"X-Debug": "kept"},
			expectedProto:           "HTTP/2.0",
			expectedStatus:          201,
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
			expectedRespTrailers:    map[string]string{"X-Debug": "kept"},
		},
		"allow": {
			reqURI:                  "/allow_me",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          201,
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
		},
		"deny passes over allow due to ordering": {
			reqURI:                  "/allow_me?id=0",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          403,
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
		"deny based on number of post arguments matching a name": {
			reqURI:                  "/hello?foobar=1&foobar=2",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          403,
			expectedRespHeadersKeys: expectedBlockingHeaders,
		},
	}

	logger := debuglog.Default().
		WithOutput(testLogOutput{t}).
		WithLevel(debuglog.LevelInfo)

	// Perform tests
	for name, tCase := range tests {
		t.Run(name, func(t *testing.T) {
			limitAction := "ProcessPartial"
			if tCase.shouldRejectOnBodyLimit {
				limitAction = "Reject"
			}
			conf := coraza.NewWAFConfig().
				WithDirectives(`
	# This is a comment
	SecDebugLogLevel 9
	SecRequestBodyAccess On
	SecResponseBodyAccess On
	SecResponseBodyMimeType text/plain
	SecRequestBodyLimitAction ` + limitAction + `
	SecRule ARGS:id "@eq 0" "id:10, phase:1,deny, status:403,msg:'Invalid id',log,auditlog"
	SecRule REQUEST_BODY "@contains eval" "id:100, phase:2,deny, status:403,msg:'Invalid request body',log,auditlog"
	SecRule RESPONSE_HEADERS:Foo "@pm bar" "id:199,phase:3,deny,t:lowercase,deny, status:401,msg:'Invalid response header',log,auditlog"
	SecRule RESPONSE_BODY "@contains password" "id:200, phase:4,deny, status:403,msg:'Invalid response body',log,auditlog"
	SecRule REQUEST_URI "/allow_me" "id:9,phase:1,allow,msg:'ALLOWED'"
	SecRule &ARGS_GET_NAMES:foobar "@eq 2" "id:11,phase:1,deny, status:403,msg:'Invalid foobar',log,auditlog"
`).WithErrorCallback(errLogger(t)).WithDebugLogger(logger)
			if l := tCase.reqBodyLimit; l > 0 {
				conf = conf.WithRequestBodyAccess().WithRequestBodyLimit(l).WithRequestBodyInMemoryLimit(l)
			}
			waf, err := coraza.NewWAF(conf)
			if err != nil {
				t.Fatal(err)
			}
			runAgainstWAF(t, tCase, waf)
		})
	}
}

func TestHttpServerWithRuleEngineOff(t *testing.T) {
	tests := map[string]httpTest{
		"no blocking true negative": {
			reqURI:                  "/hello",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          201,
			respBody:                "Hello!",
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
			expectedRespBody:        "Hello!",
		},
		"no blocking true positive header phase": {
			reqURI:                  "/hello?id=0",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          201,
			respBody:                "Downstream works!",
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
			expectedRespBody:        "Downstream works!",
		},
		"no blocking true positive body phase": {
			reqURI:                  "/hello",
			reqBody:                 "eval('cat /etc/passwd')",
			expectedProto:           "HTTP/1.1",
			expectedStatus:          201,
			respBody:                "Waf is Off!",
			expectedRespHeadersKeys: expectedNoBlockingHeaders,
			expectedRespBody:        "Waf is Off!",
		},
	}
	logger := debuglog.Default().
		WithOutput(testLogOutput{t}).
		WithLevel(debuglog.LevelInfo)

	// Perform tests
	for name, tCase := range tests {
		t.Run(name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().
				WithDirectives(`
			SecRuleEngine Off
			SecRequestBodyAccess On
			SecRule ARGS:id "@eq 0" "id:1, phase:1,deny, status:403,msg:'Invalid id',log,auditlog"
			SecRule REQUEST_BODY "@contains eval" "id:100, phase:2,deny, status:403,msg:'Invalid request body',log,auditlog"
			`).WithErrorCallback(errLogger(t)).WithDebugLogger(logger))
			if err != nil {
				t.Fatal(err)
			}
			runAgainstWAF(t, tCase, waf)
		})
	}
}

func runAgainstWAF(t *testing.T, tCase httpTest, waf coraza.WAF) {
	t.Helper()
	serverErrC := make(chan error, 1)
	defer close(serverErrC)

	// Spin up the test server
	ts := httptest.NewUnstartedServer(WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if want, have := tCase.expectedProto, req.Proto; want != have {
			t.Errorf("unexpected proto, want: %s, have: %s", want, have)
		}

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Add("coraza-middleware", "true")
		for k, v := range tCase.respHeaders {
			w.Header().Set(k, v)
		}
		for k, v := range tCase.respRawHeaders {
			w.Header()[k] = []string{v}
		}
		w.WriteHeader(201)
		if tCase.echoReqBody {
			buf, err := io.ReadAll(req.Body)
			if err != nil {
				serverErrC <- err
			}
			if _, err := w.Write(buf); err != nil {
				serverErrC <- err
			}
		} else {
			if _, err := w.Write([]byte(tCase.respBody)); err != nil {
				serverErrC <- err
			}
		}
		for k, v := range tCase.respTrailers {
			w.Header().Set(http.TrailerPrefix+k, v)
		}
	})))
	if tCase.http2 {
		ts.EnableHTTP2 = true
		ts.StartTLS()
	} else {
		ts.Start()
	}
	defer ts.Close()

	var reqBody io.Reader
	if tCase.reqBody != "" {
		reqBody = strings.NewReader(tCase.reqBody)
	}
	req, _ := http.NewRequest("POST", ts.URL+tCase.reqURI, reqBody)
	// When sending a POST request, the "application/x-www-form-urlencoded" content-type header is needed
	// being the only content-type for which by default Coraza enforces the request body processing.
	// See https://github.com/corazawaf/coraza/issues/438
	req.Header.Add("content-type", "application/x-www-form-urlencoded")
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("unexpected error when performing the request: %v", err)
	}

	if want, have := tCase.expectedStatus, res.StatusCode; want != have {
		t.Errorf("unexpected status code, want: %d, have: %d", want, have)
	}

	if !keysExistInMap(t, tCase.expectedRespHeadersKeys, res.Header) {
		t.Errorf("unexpected response headers, expected keys: %v, headers: %v", tCase.expectedRespHeadersKeys, res.Header)
	}

	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("unexpected error when reading the response body: %v", err)
	}

	if want, have := tCase.expectedRespBody, string(resBody); want != have {
		t.Errorf("unexpected response body, want: %q, have %q", want, have)
	}

	if want, have := len(tCase.expectedRespTrailers), len(res.Trailer); want != have {
		t.Errorf("unexpected response trailers, want: %v, have: %v", tCase.expectedRespTrailers, res.Trailer)
	}
	for k, v := range tCase.expectedRespTrailers {
		if have := res.Trailer.Get(k); have != v {
			t.Errorf("unexpected trailer %q, want: %q, have: %q", k, v, have)
		}
	}

	err = res.Body.Close()
	if err != nil {
		t.Errorf("failed to close the body: %v", err)
	}

	select {
	case err = <-serverErrC:
		t.Errorf("unexpected error from server when writing response body: %v", err)
	default:
		return
	}
}

func keysExistInMap(t *testing.T, keys []string, m map[string][]string) bool {
	t.Helper()
	if len(keys) != len(m) {
		return false
	}
	for _, key := range keys {
		if _, ok := m[key]; !ok {
			return false
		}
	}
	return true
}

func TestObtainStatusCodeFromInterruptionOrDefault(t *testing.T) {
	tCases := map[string]struct {
		interruptionCode   int
		interruptionAction string
		defaultCode        int
		expectedCode       int
	}{
		"action deny with no code": {
			interruptionAction: "deny",
			expectedCode:       403,
		},
		"action deny with code": {
			interruptionAction: "deny",
			interruptionCode:   202,
			expectedCode:       202,
		},
		"default code": {
			defaultCode:  204,
			expectedCode: 204,
		},
		"action drop with no code": {
			interruptionAction: "drop",
			defaultCode:        200,
			expectedCode:       403,
		},
		"action redirect with no code": {
			interruptionAction: "redirect",
			defaultCode:        200,
			expectedCode:       302,
		},
		"action redirect with code": {
			interruptionAction: "redirect",
			interruptionCode:   301,
			defaultCode:        200,
			expectedCode:       301,
		},
	}

	for name, tCase := range tCases {
		t.Run(name, func(t *testing.T) {
			want := tCase.expectedCode
			have := ObtainStatusCodeFromInterruptionOrDefault(&types.Interruption{
				Status: tCase.interruptionCode,
				Action: tCase.interruptionAction,
			}, tCase.defaultCode)
			if want != have {
				t.Errorf("unexpected status code, want %d, have %d", want, have)
			}
		})
	}
}

func TestHandlerWithNilWAF(t *testing.T) {
	delegateHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	wrappedHandler := WrapHandler(nil, delegateHandler).(http.HandlerFunc)
	if want, have := fmt.Sprintf("%v", delegateHandler), fmt.Sprintf("%v", wrappedHandler); want != have {
		t.Errorf("unexpected wrapped handler")
	}
}

func TestHandlerAPI(t *testing.T) {
	testCases := map[string]struct {
		handler            http.HandlerFunc
		expectedStatusCode int
	}{
		"empty handler": {
			handler:            func(w http.ResponseWriter, r *http.Request) {},
			expectedStatusCode: 200,
		},
		"read the request body": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					panic(err)
				}
				if string(b) != "the payload" {
					panic("unexpected payload")
				}
			},
			expectedStatusCode: 200,
		},
		"status code but no body": {
			handler:            func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) },
			expectedStatusCode: 201,
		},
		"double status code but no body": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(201)
				w.WriteHeader(202)
			},
			expectedStatusCode: 201,
		},
		"informational status code before the final one": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(201)
				_, _ = w.Write([]byte{1, 2, 3})
			},
			expectedStatusCode: 201,
		},
		"no status code and body": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte{1, 2, 3})
			},
			expectedStatusCode: 200,
		},
		"status code and body": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(201)
				_, _ = w.Write([]byte{1, 2, 3})
			},
			expectedStatusCode: 201,
		},
		"status code and multiwrite body": {
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(201)
				_, _ = w.Write([]byte{1, 2, 3})
				_, _ = w.Write([]byte{4, 5, 6})
			},
			expectedStatusCode: 201,
		},
	}

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRequestBodyLimit(3))
	if err != nil {
		t.Fatalf("unexpected error while creating the WAF: %s", err.Error())
	}

	for name, tCase := range testCases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(WrapHandler(waf, tCase.handler))
			defer srv.Close()

			res, err := http.Post(srv.URL, "application/json", bytes.NewBufferString("the payload"))
			if err != nil {
				t.Fatalf("unexpected error while performing the request: %s", err.Error())
			}
			defer res.Body.Close()

			if want, have := tCase.expectedStatusCode, res.StatusCode; want != have {
				t.Fatalf("unexpected status code, want: %d, have: %d", want, have)
			}

			_, err = io.ReadAll(res.Body)
			if err != nil {
				t.Fatalf("unexpected error while reading the body: %s", err.Error())
			}
		})
	}
}

func TestInterruptionRedirectDrop(t *testing.T) {
	const loc = "http://www.example.com/failed.html"
	tCases := map[string]struct {
		directives string
		status     int
		location   string
		closeConn  bool
	}{
		"redirect phase 1":     {"SecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,redirect:" + loc + "\"", 302, loc, false},
		"redirect 301 phase 1": {"SecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,status:301,redirect:" + loc + "\"", 301, loc, false},
		"redirect phase 3":     {"SecRule RESPONSE_STATUS \"@eq 201\" \"id:1,phase:3,redirect:" + loc + "\"", 302, loc, false},
		"drop phase 1":         {"SecRule REQUEST_URI \"@contains /\" \"id:1,phase:1,drop\"", 403, "", true},
		"drop phase 4":         {"SecRule RESPONSE_BODY \"@contains hi\" \"id:1,phase:4,drop\"", 403, "", true},
		"redirect phase 4 without body access": {"SecAction \"id:2,phase:1,pass,nolog,ctl:responseBodyAccess=Off\"\n" +
			"SecRule RESPONSE_STATUS \"@eq 201\" \"id:1,phase:4,redirect:" + loc + "\"", 302, loc, false},
	}
	for name, tCase := range tCases {
		t.Run(name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().
				WithDirectives("SecRuleEngine On\nSecResponseBodyAccess On\nSecResponseBodyMimeType text/plain\n" + tCase.directives))
			if err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(201)
				_, _ = w.Write([]byte("hi"))
			})))
			defer ts.Close()
			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			res, err := client.Get(ts.URL + "/x")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tCase.status {
				t.Errorf("status: want %d, have %d", tCase.status, res.StatusCode)
			}
			if have := res.Header.Get("Location"); have != tCase.location {
				t.Errorf("location: want %q, have %q", tCase.location, have)
			}
			if res.Close != tCase.closeConn {
				t.Errorf("connection close: want %v, have %v", tCase.closeConn, res.Close)
			}
		})
	}
}

func wrapWithBuildingBlocks(t *testing.T, waf coraza.WAF, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tx := waf.NewTransaction()
		defer func() {
			tx.ProcessLogging()
			if err := tx.Close(); err != nil {
				t.Errorf("failed to close transaction: %v", err)
			}
		}()

		if tx.IsRuleEngineOff() {
			next.ServeHTTP(w, r)
			return
		}

		if it, err := ProcessRequest(tx, r); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		} else if it != nil {
			switch it.Action {
			case "redirect":
				w.Header().Set("Location", it.Data)
			case "drop":
				w.Header().Set("Connection", "close")
			}
			w.WriteHeader(ObtainStatusCodeFromInterruptionOrDefault(it, http.StatusOK))
			return
		}

		ww, finalize := WrapResponseWriter(w, r, tx)
		next.ServeHTTP(ww, r)
		if err := finalize(); err != nil {
			t.Errorf("failed to finalize response: %v", err)
		}
	})
}

func newTestWAF(t *testing.T, directives string) coraza.WAF {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("failed to create WAF: %v", err)
	}
	return waf
}

func TestBuildingBlocksParity(t *testing.T) {
	t.Run("allowed request replays body", func(t *testing.T) {
		waf := newTestWAF(t, `
			SecRuleEngine On
			SecRequestBodyAccess On
			SecResponseBodyAccess On
		`)
		var seenBody string
		handler := wrapWithBuildingBlocks(t, waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("failed to read replayed body: %v", err)
			}
			seenBody = string(b)
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("ok"))
		}))

		req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", strings.NewReader("hello world"))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated {
			t.Fatalf("expected status 201, got %d", rec.Code)
		}
		if seenBody != "hello world" {
			t.Fatalf("expected replayed body %q, got %q", "hello world", seenBody)
		}
		if rec.Body.String() != "ok" {
			t.Fatalf("expected response body %q, got %q", "ok", rec.Body.String())
		}
	})

	t.Run("phase 1 deny skips handler", func(t *testing.T) {
		waf := newTestWAF(t, `
			SecRuleEngine On
			SecRule REQUEST_URI "@contains /blocked" "id:1,phase:1,deny,status:403"
		`)
		called := false
		handler := wrapWithBuildingBlocks(t, waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "http://example.com/blocked", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if called {
			t.Fatal("downstream handler must not be called on phase 1 deny")
		}
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected status 403, got %d", rec.Code)
		}
	})

	t.Run("response body deny returns 403 with empty body", func(t *testing.T) {
		waf := newTestWAF(t, `
			SecRuleEngine On
			SecResponseBodyAccess On
			SecResponseBodyMimeType text/plain
			SecRule RESPONSE_BODY "@contains secret-leak" "id:2,phase:4,deny,status:403"
		`)
		handler := wrapWithBuildingBlocks(t, waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("response with secret-leak inside"))
		}))

		req := httptest.NewRequest(http.MethodGet, "http://example.com/data", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected status 403, got %d", rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("expected empty response body on deny, got %q", rec.Body.String())
		}
	})

	t.Run("request body limit reject mode returns 413", func(t *testing.T) {
		waf := newTestWAF(t, `
			SecRuleEngine On
			SecRequestBodyAccess On
			SecRequestBodyLimit 5
			SecRequestBodyLimitAction Reject
		`)
		called := false
		handler := wrapWithBuildingBlocks(t, waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodPost, "http://example.com/big", bytes.NewReader([]byte("0123456789")))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if called {
			t.Fatal("downstream handler must not be called when body limit rejects")
		}
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected status 413, got %d", rec.Code)
		}
	})

	t.Run("engine off bypasses wrapper", func(t *testing.T) {
		waf := newTestWAF(t, `
			SecRuleEngine Off
			SecRule REQUEST_URI "@rx .*" "id:3,phase:1,deny,status:403"
		`)
		handler := wrapWithBuildingBlocks(t, waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("bypassed"))
		}))

		req := httptest.NewRequest(http.MethodGet, "http://example.com/anything", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected status 202, got %d", rec.Code)
		}
		if rec.Body.String() != "bypassed" {
			t.Fatalf("expected body %q, got %q", "bypassed", rec.Body.String())
		}
	})

	t.Run("status helper maps actions and handles nil", func(t *testing.T) {
		if got := ObtainStatusCodeFromInterruptionOrDefault(nil, http.StatusTeapot); got != http.StatusTeapot {
			t.Fatalf("nil interruption: expected default 418, got %d", got)
		}
		if got := ObtainStatusCodeFromInterruptionOrDefault(&types.Interruption{Action: "deny"}, http.StatusOK); got != http.StatusForbidden {
			t.Fatalf("deny status 0: expected 403, got %d", got)
		}
		if got := ObtainStatusCodeFromInterruptionOrDefault(&types.Interruption{Action: "deny", Status: 418}, http.StatusOK); got != 418 {
			t.Fatalf("deny status 418: expected 418, got %d", got)
		}
		if got := ObtainStatusCodeFromInterruptionOrDefault(&types.Interruption{Action: "redirect"}, http.StatusOK); got != http.StatusFound {
			t.Fatalf("redirect status 0: expected 302, got %d", got)
		}
		if got := ObtainStatusCodeFromInterruptionOrDefault(&types.Interruption{Action: "log"}, http.StatusCreated); got != http.StatusCreated {
			t.Fatalf("non-disruptive action: expected default 201, got %d", got)
		}
	})

	t.Run("unreadable request body returns error without calling handler", func(t *testing.T) {
		waf := newTestWAF(t, `
			SecRuleEngine On
			SecRequestBodyAccess On
		`)
		called := false
		handler := wrapWithBuildingBlocks(t, waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
		}))

		req := httptest.NewRequest(http.MethodPost, "http://example.com/err", io.NopCloser(errReader{}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if called {
			t.Fatal("downstream handler must not be called on body read error")
		}
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected status 500, got %d", rec.Code)
		}
	})

	t.Run("hijacked connection makes finalizer a no-op", func(t *testing.T) {
		waf := newTestWAF(t, `
			SecRuleEngine On
			SecResponseBodyAccess On
		`)
		hw := &stubHijackWriter{ResponseRecorder: httptest.NewRecorder()}
		req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
		tx := waf.NewTransaction()
		defer func() {
			if err := tx.Close(); err != nil {
				t.Errorf("failed to close transaction: %v", err)
			}
		}()

		ww, finalize := WrapResponseWriter(hw, req, tx)
		hj, ok := ww.(http.Hijacker)
		if !ok {
			t.Fatal("expected wrapped writer to implement http.Hijacker")
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Fatalf("unexpected hijack error: %v", err)
		}
		_ = conn.Close()

		if err := finalize(); err != nil {
			t.Fatalf("expected no-op finalizer after hijack, got %v", err)
		}
		if hw.ResponseRecorder.Result().StatusCode != http.StatusOK || hw.wroteHeader {
			t.Fatal("finalizer must not write headers after hijack")
		}
	})
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

type stubHijackWriter struct {
	*httptest.ResponseRecorder
	wroteHeader bool
}

func (s *stubHijackWriter) WriteHeader(code int) {
	s.wroteHeader = true
	s.ResponseRecorder.WriteHeader(code)
}

func (s *stubHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, bufio.NewReadWriter(bufio.NewReader(c1), bufio.NewWriter(c1)), nil
}
