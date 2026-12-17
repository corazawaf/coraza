// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows && !plan9

package auditlog

import (
	"log/syslog"
	"testing"
	"time"
)

func Test_syslogWriter_WriteStalledCollector(t *testing.T) {
	release := make(chan struct{})
	w := NewSyslogWriter()
	w.formatter = new(noopFormatter)
	w.Syslog = syslogMock(func(syslog.Priority, string) error {
		<-release
		return nil
	})

	write := func() error {
		errc := make(chan error, 1)
		go func() { errc <- w.Write(&Log{}) }()
		select {
		case err := <-errc:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("Write did not return while the collector was stalled")
			return nil
		}
	}

	// the first write holds the slot, the second cannot get it
	for i := 0; i < 2; i++ {
		if err := write(); err == nil {
			t.Fatalf("write %d: expected a timeout error", i)
		}
	}

	// concurrent records do not queue up: each one waits at most one timeout
	w.timeout = 100 * time.Millisecond
	errc := make(chan error, 8)
	start := time.Now()
	for i := 0; i < cap(errc); i++ {
		go func() { errc <- w.Write(&Log{}) }()
	}
	for i := 0; i < cap(errc); i++ {
		if err := <-errc; err == nil {
			t.Fatal("concurrent write: expected a timeout error")
		}
	}
	if elapsed := time.Since(start); elapsed > 4*w.timeout {
		t.Fatalf("concurrent writes took %v, want at most %v", elapsed, 4*w.timeout)
	}

	close(release)
	// the slot is freed once the stalled write returns
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := write()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("write after release: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
