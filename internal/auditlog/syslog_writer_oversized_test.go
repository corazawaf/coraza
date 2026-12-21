// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows && !plan9

package auditlog

import (
	"fmt"
	"log/syslog"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestSyslogWriterOversizedRecord(t *testing.T) {
	const limit = 2048
	// An id longer than the transport takes: written whole in the prefix, no piece would fit.
	longID := strings.Repeat("i", 3000)
	tests := []struct {
		name        string
		id          string
		prefixID    string
		interrupted bool
	}{
		{name: "interrupted=false", id: "tx42", prefixID: "tx42"},
		{name: "interrupted=true", id: "tx42", prefixID: "tx42", interrupted: true},
		{name: "id longer than a datagram", id: longID, prefixID: longID[:95] + "-9b99964f5ddfef8ea1d37a4b46c14047"},
	}
	for _, tt := range tests {
		interrupted := tt.interrupted
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			var priorities []syslog.Priority
			w := NewSyslogWriter()
			w.formatter = new(jsonFormatter)
			w.Syslog = syslogMock(func(p syslog.Priority, m string) error {
				if len(m) > limit {
					return &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("write", syscall.EMSGSIZE)}
				}
				got = append(got, m)
				priorities = append(priorities, p)
				return nil
			})
			padding := strings.Repeat("A", 10000)
			al := &Log{Transaction_: Transaction{ID_: tt.id, IsInterrupted_: interrupted, Request_: &TransactionRequest{
				Method_: "GET", URI_: "/" + padding,
			}}}
			if err := w.Write(al); err != nil {
				t.Fatalf("oversized record was refused: %v", err)
			}
			if len(got) < 2 {
				t.Fatalf("expected the record in several messages, got %d", len(got))
			}
			want := syslog.LOG_INFO
			if interrupted {
				want = syslog.LOG_ERR
			}
			var joined strings.Builder
			for i, m := range got {
				if priorities[i] != want {
					t.Errorf("piece %d priority = %v, want %v", i, priorities[i], want)
				}
				prefix := fmt.Sprintf(`[coraza audit log tx_id=%q part %d/%d] `, tt.prefixID, i+1, len(got))
				if !strings.HasPrefix(m, prefix) {
					t.Fatalf("piece %d does not start with the writer's prefix: %.60q", i, m)
				}
				joined.WriteString(strings.TrimPrefix(m, prefix))
			}
			if !strings.Contains(joined.String(), padding) || !strings.Contains(joined.String(), `"id":"`+tt.id+`"`) {
				t.Error("pieces do not add up to the complete record")
			}
		})
	}
}
