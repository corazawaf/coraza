// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !tinygo && !coraza.disabled_operators.inspectFile

package operators

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "approver.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// The timeout covers the processes the program started, not only the program.
func TestInspectFileTimeoutKillsDescendants(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	script := writeScript(t, "sleep 60 &\necho $! > "+pidFile+"\nwait\n")
	op := &inspectFile{path: script, timeout: 4 * time.Second}

	start := time.Now()
	if op.Evaluate(nil, "x") {
		t.Error("a timed-out program must not match")
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("Evaluate took %v, the timeout is 4s", d)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	gone := false
	for i := 0; i < 50; i++ {
		if syscall.Kill(pid, 0) != nil {
			gone = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !gone {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Error("the process started by the program is still running")
	}
}

// A program that answered and exited still counts, even if it left a process behind
// that holds the output pipe.
func TestInspectFileVerdictWithProcessLeftBehind(t *testing.T) {
	script := writeScript(t, "sleep 20 &\necho '0 FOUND'\n")
	op := &inspectFile{path: script, timeout: 10 * time.Second}

	start := time.Now()
	if !op.Evaluate(nil, "x") {
		t.Error("the verdict of the program was lost")
	}
	if d := time.Since(start); d > 12*time.Second {
		t.Errorf("Evaluate waited %v for the process left behind", d)
	}
}
