// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !plan9 && !coraza.disabled_operators.inspectFile

package operators

import (
	"errors"
	"runtime"
	"syscall"
)

// errFilenameExcedRange is ERROR_FILENAME_EXCED_RANGE: CreateProcess, command line too long.
const errFilenameExcedRange = syscall.Errno(206)

// isArgumentTooLong reports whether the program was not started because the value is too long.
func isArgumentTooLong(err error) bool {
	if runtime.GOOS == "windows" {
		return errors.Is(err, errFilenameExcedRange)
	}
	return errors.Is(err, syscall.E2BIG)
}
