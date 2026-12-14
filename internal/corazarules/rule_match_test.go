// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazarules

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/variables"
	"github.com/corazawaf/coraza/v3/types"
)

func TestErrorLogMessagesSizesNoExtraRuleDetails(t *testing.T) {
	matchedRule := &MatchedRule{
		Rule_: &RuleMetadata{
			ID_: 1234,
		},
		MatchedDatas_: []types.MatchData{
			&MatchData{
				Variable_: variables.RequestURI,
				Key_:      "REQUEST_URI",
				Value_:    "/",
				Message_:  "",
				Data_:     "",
			},
		},
	}
	LogSizeWithoutMsg := len(matchedRule.ErrorLog())
	matchedRule.MatchedDatas_[0].(*MatchData).Message_ = strings.Repeat("a", 300)
	logWithMsg := matchedRule.ErrorLog()
	logSizeWithMsg := len(logWithMsg)
	// The parent message is repeated twice when logging error log
	if lenDiff := logSizeWithMsg - LogSizeWithoutMsg; lenDiff != maxSizeLogMessage*2 {
		t.Errorf("Expected message repeated twice with total len equal to %d, got %d", maxSizeLogMessage*2, lenDiff)
	}
	matchedRule.MatchedDatas_[0].(*MatchData).Data_ = strings.Repeat("b", 300)
	logWithMsgData := matchedRule.ErrorLog()
	logSizeWithMsgData := len(logWithMsgData)
	if lenDiff := logSizeWithMsgData - logSizeWithMsg; lenDiff != maxSizeLogMessage {
		t.Errorf("Expected data message with len equal to %d, got %d", maxSizeLogMessage, lenDiff)
	}
}
func TestErrorLogMessages(t *testing.T) {
	matchedRule := &MatchedRule{
		Rule_: &RuleMetadata{
			ID_: 1234,
		},
		MatchedDatas_: []types.MatchData{
			&MatchData{
				Variable_: variables.RequestURI,
				Key_:      "REQUEST_URI",
				Value_:    "/",
				Message_:  "",
				Data_:     "",
			},
		},
	}
	testCases := map[string]struct {
		disruptive       bool
		disruptiveAction DisruptiveAction
		expectedLogLine  string
	}{
		"no disruptive action": {
			disruptive:      false,
			expectedLogLine: "Coraza: Warning.",
		},
		"Deny disruptive action": {
			disruptive:       true,
			disruptiveAction: DisruptiveActionDeny,
			expectedLogLine:  "Coraza: Access denied",
		},
		"Allow disruptive action": {
			disruptive:       true,
			disruptiveAction: DisruptiveActionAllow,
			expectedLogLine:  "Coraza: Access allowed",
		},
		"Drop disruptive action": {
			disruptive:       true,
			disruptiveAction: DisruptiveActionDrop,
			expectedLogLine:  "Coraza: Access dropped",
		},
		"Pass disruptive action": {
			disruptive:       true,
			disruptiveAction: DisruptiveActionPass,
			expectedLogLine:  "Coraza: Warning.",
		},
		"Redirect disruptive action": {
			disruptive:       true,
			disruptiveAction: DisruptiveActionRedirect,
			expectedLogLine:  "Coraza: Access redirected",
		},
		"Custom disruptive action": {
			disruptive:       true,
			disruptiveAction: DisruptiveActionUnknown,
			expectedLogLine:  "Coraza: Custom disruptive action",
		},
	}

	for name, tCase := range testCases {
		t.Run(name, func(t *testing.T) {
			matchedRule.Disruptive_ = tCase.disruptive
			if tCase.disruptive {
				matchedRule.DisruptiveAction_ = tCase.disruptiveAction
			}
			logLine := matchedRule.ErrorLog()
			if !strings.Contains(logLine, tCase.expectedLogLine) {
				t.Errorf("Expected string \"%s\", got %s", tCase.expectedLogLine, logLine)
			}
		})
	}
}

func TestErrorLogMessagesSizesWithExtraRuleDetails(t *testing.T) {
	matchedRule := &MatchedRule{
		Rule_: &RuleMetadata{
			ID_: 1234,
		},
		MatchedDatas_: []types.MatchData{
			&MatchData{
				Variable_: variables.RequestURI,
				Key_:      "REQUEST_URI",
				Value_:    "/",
				Message_:  " ",
				Data_:     " ",
			},
			&MatchData{
				Variable_: variables.RequestURI,
				Key_:      "REQUEST_URI",
				Value_:    "/",
				Message_:  strings.Repeat("c", 300),
				Data_:     "",
			},
		},
	}
	logWithExtraMsg := matchedRule.ErrorLog()
	expectedExtraMsgLine := "\"" + strings.Repeat("c", maxSizeLogMessage) + "\""
	if !strings.Contains(logWithExtraMsg, expectedExtraMsgLine) {
		t.Errorf("Expected \"%s\" in log string, got %s", expectedExtraMsgLine, logWithExtraMsg)
	}

	matchedRule.MatchedDatas_[1].(*MatchData).Data_ = strings.Repeat("d", 300)
	logWithExtraMsgData := matchedRule.ErrorLog()

	expectedExtraDataLine := "\"" + strings.Repeat("d", maxSizeLogMessage) + "\""
	if !strings.Contains(logWithExtraMsgData, expectedExtraDataLine) {
		t.Errorf("Expected \"%s\" in log string, got %s", expectedExtraDataLine, logWithExtraMsgData)
	}

	extraMsgLine := "msg_match_"
	if !strings.Contains(logWithExtraMsg, extraMsgLine) {
		t.Errorf("Expected \"%s\" in log string, got %s", extraMsgLine, extraMsgLine)
	}
	extraDataLine := "data_match_"
	if !strings.Contains(logWithExtraMsgData, extraDataLine) {
		t.Errorf("Expected \"%s\" in log string, got %s", extraDataLine, extraDataLine)
	}
}

func TestLogsLimitExtraRuleDetails(t *testing.T) {
	const total, limit = 100, 16
	datas := make([]types.MatchData, total)
	for i := range datas {
		datas[i] = &MatchData{Variable_: variables.RequestURI, Key_: "k", Value_: "v", Message_: "m", Data_: "d"}
	}
	mr := &MatchedRule{Rule_: &RuleMetadata{ID_: 1}, MatchedDatas_: datas}

	for name, logLine := range map[string]string{"error": mr.ErrorLog(), "audit": mr.AuditLog()} {
		t.Run(name, func(t *testing.T) {
			if got := strings.Count(logLine, "[data_match_"); name == "error" && got != limit {
				t.Errorf("expected %d extra details, got %d", limit, got)
			}
			if got := strings.Count(logLine, "[id "); got > limit+1 {
				t.Errorf("expected at most %d records, got %d", limit+1, got)
			}
			want := `[matches_omitted "83"]`
			if !strings.HasSuffix(logLine, want) {
				t.Errorf("expected suffix %s, got %.200s", want, logLine[max(0, len(logLine)-200):])
			}
		})
	}
}

func TestErrorLogMessageIsSingleLine(t *testing.T) {
	testCases := map[string]string{
		"line breaks and fake fields": "HPP (user\n[client \"x\"] forged [id \"9\"]\n)",
		"carriage return":             "a\r[client \"x\"] b",
		"same line fake field":        "x [id \"9\"] y",
		"ends with a quote":           "tail\"",
	}
	for name, msg := range testCases {
		t.Run(name, func(t *testing.T) {
			matchedRule := &MatchedRule{
				ClientIPAddress_: "198.51.100.7",
				Rule_:            &RuleMetadata{ID_: 1234},
				MatchedDatas_: []types.MatchData{
					&MatchData{Variable_: variables.RequestURI, Key_: "REQUEST_URI", Value_: "/", Message_: msg},
				},
			}
			logLine := matchedRule.ErrorLog()
			if strings.ContainsAny(logLine, "\r\n") {
				t.Errorf("Expected a single line, got %q", logLine)
			}
			if n := strings.Count(logLine, "[client \""); n != 1 {
				t.Errorf("Expected one [client \" field, got %d in %q", n, logLine)
			}
			// The id field is the genuine one only; the msg copies hold it escaped.
			if n := strings.Count(logLine, "[id \""); n != 1 {
				t.Errorf("Expected one [id \" field, got %d in %q", n, logLine)
			}
		})
	}
}

// Not a profile: LogContains reads ErrorLog, which does not name the matched
// variable. Under multiphase evaluation ARGS is split into ARGS_GET and
// ARGS_POST, and the audit log line names the variable the rule used.
func TestAuditLogNamesSplitVariableAsUsed(t *testing.T) {
	matchedRule := &MatchedRule{
		Rule_: &RuleMetadata{ID_: 1234, Operator_: "@rx"},
		MatchedDatas_: []types.MatchData{
			&MatchData{Variable_: variables.ArgsGet, NameAs_: variables.Args, Key_: "id", Value_: "1"},
		},
	}
	if logLine := matchedRule.AuditLog(); !strings.Contains(logLine, " at ARGS:id.") {
		t.Errorf("Expected the match at ARGS:id, got %q", logLine)
	}
}
