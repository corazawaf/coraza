// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/valllabh/ocsf-schema-golang/ocsf/v1_2_0/events/application"
)

// a real transaction holds time.Now().UnixNano()
func TestOCSFTimestampUnits(t *testing.T) {
	const startNanos = int64(1_700_000_000_123_456_789)
	al := *createAuditLogs()[0]
	al.Transaction_.UnixTimestamp_ = startNanos

	before := time.Now().UnixMilli()
	data, err := (&ocsfFormatter{}).Format(&al)
	if err != nil {
		t.Fatal(err)
	}
	after := time.Now().UnixMilli()

	var wra application.WebResourcesActivity
	if err := json.Unmarshal(data, &wra); err != nil {
		t.Fatal(err)
	}
	if want := int64(1_700_000_000_123); wra.Time != want {
		t.Errorf("time = %d, want %d milliseconds", wra.Time, want)
	}
	if want := int64(1_700_000_000_123); wra.StartTime != want {
		t.Errorf("start_time = %d, want %d milliseconds", wra.StartTime, want)
	}
	if wra.Metadata == nil {
		t.Fatal("no metadata")
	}
	if got := wra.Metadata.LoggedTime; got < before || got > after {
		t.Errorf("logged_time = %d, want milliseconds between %d and %d", got, before, after)
	}
	// the schema gives timezone_offset in minutes, within -1080 to +1080
	_, seconds := time.Now().Zone()
	if got := int(wra.TimezoneOffset); got != seconds/60 || got < -1080 || got > 1080 {
		t.Errorf("timezone_offset = %d, want %d minutes", got, seconds/60)
	}
}
