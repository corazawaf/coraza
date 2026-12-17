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
	for _, interrupted := range []bool{false, true} {
		t.Run(fmt.Sprintf("interrupted=%v", interrupted), func(t *testing.T) {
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
			al := &Log{Transaction_: Transaction{ID_: "tx42", IsInterrupted_: interrupted, Request_: &TransactionRequest{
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
				prefix := fmt.Sprintf(`[coraza audit log tx_id="tx42" part %d/%d] `, i+1, len(got))
				if !strings.HasPrefix(m, prefix) {
					t.Fatalf("piece %d does not start with the writer's prefix: %.60q", i, m)
				}
				joined.WriteString(strings.TrimPrefix(m, prefix))
			}
			if !strings.Contains(joined.String(), padding) || !strings.Contains(joined.String(), `"id":"tx42"`) {
				t.Error("pieces do not add up to the complete record")
			}
		})
	}
}
