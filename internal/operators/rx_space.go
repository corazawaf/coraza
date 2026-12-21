// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import utils "github.com/corazawaf/coraza/v3/internal/strings"

func pcreSpaceClasses(expr string) string {
	return utils.PCRESpaceClasses(expr)
}
