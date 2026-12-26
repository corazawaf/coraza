// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import stringsutil "github.com/corazawaf/coraza/v3/internal/strings"

func removeCommentsChar(value string) (string, bool, error) {
	pos := firstCommentToken(value, true)
	if pos < 0 {
		return value, false, nil
	}

	inputLen := len(value)
	res := make([]byte, pos, inputLen)
	copy(res, value[:pos])
	for i := pos; i < inputLen; {
		switch {
		case value[i] == '/' && (i+1 < inputLen) && value[i+1] == '*':
			i += 2
		case value[i] == '*' && (i+1 < inputLen) && value[i+1] == '/':
			i += 2
		case value[i] == '<' &&
			(i+1 < inputLen) &&
			value[i+1] == '!' &&
			(i+2 < inputLen) &&
			value[i+2] == '-' &&
			(i+3 < inputLen) &&
			value[i+3] == '-':
			i += 4
		case value[i] == '-' &&
			(i+1 < inputLen) && value[i+1] == '-' &&
			(i+2 < inputLen) && value[i+2] == '>':
			i += 3
		case value[i] == '-' && (i+1 < inputLen) && value[i+1] == '-':
			i += 2
		case value[i] == '#':
			i += 1
		default:
			res = append(res, value[i])
			i += 1
		}
	}
	// Copy compacted output so a short result does not retain an input-sized buffer.
	if len(res) <= inputLen/2 {
		return string(res), true, nil
	}
	return stringsutil.WrapUnsafe(res), true, nil
}
