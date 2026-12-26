// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"strings"

	stringsutil "github.com/corazawaf/coraza/v3/internal/strings"
)

func replaceComments(data string) (string, bool, error) {
	transformedData, changed := doReplaceComments(data)
	return transformedData, changed, nil
}

func doReplaceComments(value string) (string, bool) {
	idx := strings.Index(value, "/*")
	if idx < 0 {
		return value, false
	}

	inputLen := len(value)
	buf := make([]byte, inputLen)
	copy(buf, value[:idx])

	i := idx + 2
	j := idx
	incomment := true

	for i < inputLen {
		if !incomment {
			if value[i] == '/' && i+1 < inputLen && value[i+1] == '*' {
				incomment = true
				i += 2
			} else {
				buf[j] = value[i]
				i++
				j++
			}
		} else {
			if value[i] == '*' && i+1 < inputLen && value[i+1] == '/' {
				incomment = false
				i += 2
				buf[j] = ' '
				j++
			} else {
				i++
			}
		}
	}

	if incomment {
		buf[j] = ' '
		j++
	}

	// Copy compacted output so a short result does not retain an input-sized buffer.
	if j <= inputLen/2 {
		return string(buf[:j]), true
	}
	return stringsutil.WrapUnsafe(buf[:j]), true
}
