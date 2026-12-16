// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !tinygo && !coraza.disabled_operators.inspectFile

package operators

import (
	"os/exec"
	"syscall"
)

// killProcessGroupOnCancel runs the program in its own process group and, on timeout,
// kills the whole group.
func killProcessGroupOnCancel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
