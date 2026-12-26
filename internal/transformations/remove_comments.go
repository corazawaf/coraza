// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import stringsutil "github.com/corazawaf/coraza/v3/internal/strings"

func firstCommentToken(value string, matchClose bool) int {
	n := len(value)
	for i := 0; i < n; i++ {
		switch value[i] {
		case '#':
			return i
		case '/':
			if i+1 < n && value[i+1] == '*' {
				return i
			}
		case '*':
			if matchClose && i+1 < n && value[i+1] == '/' {
				return i
			}
		case '-':
			if i+1 < n && value[i+1] == '-' {
				return i
			}
		case '<':
			if i+3 < n && value[i+1] == '!' && value[i+2] == '-' && value[i+3] == '-' {
				return i
			}
		}
	}
	return -1
}

func removeComments(value string) (string, bool, error) {
	pos := firstCommentToken(value, false)
	if pos < 0 {
		return value, false, nil
	}

	inputLen := len(value)
	buf := make([]byte, inputLen)
	copy(buf, value[:pos])

	i := pos
	j := pos
	incomment := false
	// an HTML comment ends only at -->, a C-style comment only at */
	htmlComment := false

	for i < inputLen {
		if !incomment {
			switch {
			case value[i] == '/' && i+1 < inputLen && value[i+1] == '*':
				incomment = true
				htmlComment = false
				i += 2
			case value[i] == '<' && i+3 < inputLen && value[i+1] == '!' && value[i+2] == '-' && value[i+3] == '-':
				incomment = true
				htmlComment = true
				i += 4
			case value[i] == '-' && i+1 < inputLen && value[i+1] == '-', value[i] == '#':
				// Line comment: skip to the line feed, which is kept.
				for i < inputLen && value[i] != '\n' {
					i++
				}
			default:
				buf[j] = value[i]
				i++
				j++
			}
		} else {
			switch {
			case !htmlComment && value[i] == '*' && i+1 < inputLen && value[i+1] == '/':
				incomment = false
				i += 2
			case htmlComment && value[i] == '-' && i+2 < inputLen && value[i+1] == '-' && value[i+2] == '>':
				incomment = false
				i += 3
			default:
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
		return string(buf[:j]), true, nil
	}
	return stringsutil.WrapUnsafe(buf[:j]), true, nil
}
