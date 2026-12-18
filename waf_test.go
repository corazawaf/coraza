// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package coraza

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/types"
)

// wafWithRules mirrors experimental.WAFWithRules for testing without import cycle.
type wafWithRules interface {
	RulesCount() int
}

func TestRequestBodyLimit(t *testing.T) {
	testCases := map[string]struct {
		expectedErr   error
		limit         int
		inMemoryLimit int
	}{
		"empty limit": {
			limit:         0,
			inMemoryLimit: 2,
			expectedErr:   errors.New("request body limit should be bigger than 0"),
		},
		"empty memory limit": {
			limit:         2,
			inMemoryLimit: 0,
			expectedErr:   errors.New("request body memory limit should be bigger than 0"),
		},
		"memory limit bigger than limit": {
			limit:         5,
			inMemoryLimit: 9,
			expectedErr:   errors.New("request body limit should be at least the memory limit"),
		},
		"limit bigger than the hard limit": {
			limit:       1073741825,
			expectedErr: errors.New("request body limit should be at most 1GiB"),
		},
		"right limits": {
			limit:         100,
			inMemoryLimit: 50,
		},
	}

	for name, tCase := range testCases {
		t.Run(name, func(t *testing.T) {
			cfg := NewWAFConfig().(*wafConfig)
			cfg.requestBodyLimit = &tCase.limit
			cfg.requestBodyInMemoryLimit = &tCase.inMemoryLimit

			_, err := NewWAF(cfg)
			if tCase.expectedErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %s", err.Error())
				}
			} else {
				if err == nil {
					t.Fatal("expected error")
				}

				if want, have := tCase.expectedErr, err; want.Error() != have.Error() {
					t.Fatalf("unexpected error: want %q, have %q", want, have)
				}
			}
		})
	}
}

func TestResponseBodyLimit(t *testing.T) {
	testCases := map[string]struct {
		expectedErr error
		limit       int
	}{
		"empty limit": {
			limit:       0,
			expectedErr: errors.New("response body limit should be bigger than 0"),
		},
		"limit bigger than the hard limit": {
			limit:       1073741825,
			expectedErr: errors.New("response body limit should be at most 1GiB"),
		},
		"right limit": {
			limit: 100,
		},
	}

	for name, tCase := range testCases {
		t.Run(name, func(t *testing.T) {
			cfg := NewWAFConfig().(*wafConfig)
			cfg.responseBodyLimit = &tCase.limit

			_, err := NewWAF(cfg)
			if tCase.expectedErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %s", err.Error())
				}
			} else {
				if err == nil {
					t.Fatal("expected error")
				}

				if want, have := tCase.expectedErr, err; want.Error() != have.Error() {
					t.Fatalf("unexpected error: want %q, have %q", want, have)
				}
			}
		})
	}
}

func TestNewTransactionWithIDRejectsTrailingControl(t *testing.T) {
	waf, err := NewWAF(NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	tx := waf.NewTransactionWithID("abc\n")
	t.Cleanup(func() {
		if err := tx.Close(); err != nil {
			t.Errorf("close transaction: %v", err)
		}
	})
	if got := tx.ID(); got == "abc" || got == "abc\n" {
		t.Fatalf("expected a generated transaction ID, got %q", got)
	}
}

type testAuditLogWriter struct {
	plugintypes.AuditLogWriter
}

func (*testAuditLogWriter) Init(plugintypes.AuditLogConfig) error {
	return nil
}

func TestPopulateAuditLog(t *testing.T) {
	writer := &testAuditLogWriter{}

	testCases := map[string]struct {
		config  *wafConfig
		check   func(*testing.T, *corazawaf.WAF)
		wantErr bool
	}{
		"empty config": {
			config: &wafConfig{},
			check:  func(*testing.T, *corazawaf.WAF) {},
		},
		"with relevant only": {
			config: &wafConfig{
				auditLog: &auditLogConfig{
					relevantOnly: true,
				},
			},
			check: func(t *testing.T, waf *corazawaf.WAF) {
				if waf.AuditEngine != types.AuditEngineRelevantOnly {
					t.Fatal("expected AuditLogRelevantOnly to be true")
				}
			},
		},
		"with parts": {
			config: &wafConfig{
				auditLog: &auditLogConfig{
					parts: types.AuditLogParts("ABEZ"),
				},
			},
			check: func(t *testing.T, waf *corazawaf.WAF) {
				if want, have := "ABEZ", string(waf.AuditLogParts); want != have {
					t.Fatalf("unexpected AuditLogParts: want %s, have %s", want, have)
				}
			},
		},
		"with parts missing A and Z": {
			config: &wafConfig{
				auditLog: &auditLogConfig{
					parts: types.AuditLogParts("BE"),
				},
			},
			check: func(t *testing.T, waf *corazawaf.WAF) {
				if waf.AuditLogParts != nil {
					t.Fatalf("expected AuditLogParts to stay unset, have %q", waf.AuditLogParts)
				}
			},
			wantErr: true,
		},
		"with empty parts": {
			config: &wafConfig{
				auditLog: &auditLogConfig{
					parts: types.AuditLogParts(""),
				},
			},
			check:   func(*testing.T, *corazawaf.WAF) {},
			wantErr: true,
		},
		"with audit log writer": {
			config: &wafConfig{
				auditLog: &auditLogConfig{writer: writer},
			},
			check: func(t *testing.T, waf *corazawaf.WAF) {
				if waf.AuditLogWriter() != writer {
					t.Fatal("expected AuditLogWriter to be set")
				}
			},
		},
	}

	for name, tCase := range testCases {
		t.Run(name, func(t *testing.T) {
			waf := &corazawaf.WAF{}
			if err := populateAuditLog(waf, tCase.config); (err != nil) != tCase.wantErr {
				t.Fatalf("populateAuditLog() error = %v, wantErr %v", err, tCase.wantErr)
			}
			tCase.check(t, waf)
		})
	}
}

func TestNewWAFRejectsAuditLogPartsWithoutAAndZ(t *testing.T) {
	_, err := NewWAF(&wafConfig{auditLog: &auditLogConfig{parts: types.AuditLogParts("BE")}})
	if err == nil || !strings.Contains(err.Error(), "invalid WAF config from audit log") {
		t.Fatalf("NewWAF() error = %v, want an invalid audit log config error", err)
	}
}

func TestDetectionOnlyEnforcesProcessPartialBodyLimitActions(t *testing.T) {
	waf, err := NewWAF(NewWAFConfig().WithDirectives(`
		SecRuleEngine DetectionOnly
		SecRequestBodyAccess On
		SecRequestBodyLimitAction Reject
		SecResponseBodyAccess On
		SecResponseBodyLimitAction Reject
	`))
	if err != nil {
		t.Fatal(err)
	}

	w := waf.(wafWrapper).waf
	if w.RequestBodyLimitAction != types.BodyLimitActionProcessPartial {
		t.Fatalf("expected RequestBodyLimitAction to be ProcessPartial in DetectionOnly mode, got %v", w.RequestBodyLimitAction)
	}
	if w.ResponseBodyLimitAction != types.BodyLimitActionProcessPartial {
		t.Fatalf("expected ResponseBodyLimitAction to be ProcessPartial in DetectionOnly mode, got %v", w.ResponseBodyLimitAction)
	}
}

func TestNewWAFWarnsWhenNoRuleReadsSignal(t *testing.T) {
	const (
		argsWarning    = "No loaded rule reads ARGUMENTS_LIMIT_REACHED"
		reqbodyWarning = "No loaded rule reads REQBODY_ERROR"
	)
	tests := []struct {
		name       string
		directives string
		want       []string
	}{
		{
			name:       "no rules",
			directives: "SecRuleEngine On",
			want:       []string{argsWarning, reqbodyWarning},
		},
		{
			name: "both read, one through a chained count",
			directives: `SecRuleEngine On
SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,deny"
SecRule REQUEST_METHOD "POST" "id:2,phase:2,deny,chain"
  SecRule &ARGUMENTS_LIMIT_REACHED "@eq 1"`,
		},
		{
			name: "only REQBODY_ERROR read",
			directives: `SecRuleEngine On
SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,deny"`,
			want: []string{argsWarning},
		},
		{
			name: "reading rule removed at parse time",
			directives: `SecRuleEngine On
SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,deny"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:2,phase:2,deny"
SecRuleRemoveById 2`,
			want: []string{argsWarning},
		},
		{
			name: "reading rule has the variable excluded as a whole",
			directives: `SecRuleEngine On
SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,deny"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:2,phase:2,deny"
SecRuleUpdateTargetById 1 "!REQBODY_ERROR"`,
			want: []string{reqbodyWarning},
		},
		{
			name:       "engine off",
			directives: "SecRuleEngine Off",
		},
		{
			name:       "detection only",
			directives: "SecRuleEngine DetectionOnly",
			want:       []string{argsWarning, reqbodyWarning},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(&logs)
			if _, err := NewWAF(NewWAFConfig().WithDebugLogger(logger).WithDirectives(tt.directives)); err != nil {
				t.Fatal(err)
			}
			for _, w := range []string{argsWarning, reqbodyWarning} {
				want := 0
				if slices.Contains(tt.want, w) {
					want = 1
				}
				if got := strings.Count(logs.String(), w); got != want {
					t.Errorf("warning %q logged %d times, want %d\nlogs:\n%s", w, got, want, logs.String())
				}
			}
		})
	}
}

func TestRulesCount(t *testing.T) {
	waf, err := NewWAF(NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}

	rules, ok := waf.(wafWithRules)
	if !ok {
		t.Fatal("WAF does not implement WAFWithRules")
	}
	if rules.RulesCount() != 0 {
		t.Fatalf("expected 0 rules, got %d", rules.RulesCount())
	}

	waf, err = NewWAF(NewWAFConfig().
		WithDirectives(`SecRule REMOTE_ADDR "127.0.0.1" "id:1,phase:1,deny,status:403"`).
		WithDirectives(`SecRule REQUEST_URI "/test" "id:2,phase:1,deny,status:403"`))
	if err != nil {
		t.Fatal(err)
	}

	rules, ok = waf.(wafWithRules)
	if !ok {
		t.Fatal("WAF does not implement WAFWithRules")
	}
	if rules.RulesCount() != 2 {
		t.Fatalf("expected 2 rules, got %d", rules.RulesCount())
	}
}
