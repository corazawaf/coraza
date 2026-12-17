// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !tinygo && !coraza.disabled_operators.inspectFile

package operators

import "os/exec"

// killProcessGroupOnCancel does nothing here: only the program is killed on timeout.
func killProcessGroupOnCancel(*exec.Cmd) {}
