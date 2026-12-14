// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

func removeComments(value string) (string, bool, error) {
	inputLen := len(value)
	input := []byte(value)

	var i, j int
	changed := false
	incomment := false
	// an HTML comment ends only at -->, a C-style comment only at */
	htmlComment := false

	for i < inputLen {
		if !incomment {
			switch {
			case (input[i] == '/') && (i+1 < inputLen) && (input[i+1] == '*'):
				incomment = true
				htmlComment = false
				changed = true
				i += 2
			case (input[i] == '<') && (i+3 < inputLen) && (input[i+1] == '!') && (input[i+2] == '-') && (input[i+3] == '-'):
				incomment = true
				htmlComment = true
				changed = true
				i += 4
			case (input[i] == '-') && (i+1 < inputLen) && (input[i+1] == '-'), input[i] == '#':
				// Line comment: skip to the line feed, which is kept.
				changed = true
				for i < inputLen && input[i] != '\n' {
					i++
				}
			default:
				input[j] = input[i]
				i++
				j++
			}
		} else {
			switch {
			case !htmlComment && (input[i] == '*') && (i+1 < inputLen) && (input[i+1] == '/'):
				incomment = false
				i += 2
			case htmlComment && (input[i] == '-') && (i+2 < inputLen) && (input[i+1] == '-') && (input[i+2] == '>'):
				incomment = false
				i += 3
			default:
				i++
			}
		}
	}

	if incomment {
		changed = true
		input[j] = ' '
		j++
	}
	return string(input[0:j]), changed, nil
}
