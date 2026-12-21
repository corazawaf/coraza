// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"strconv"
	"strings"
	"unicode/utf8"

	utils "github.com/corazawaf/coraza/v3/internal/strings"
)

func escapeSeqDecode(input string) (string, bool, error) {
	if i := strings.IndexByte(input, '\\'); i != -1 {
		// TODO: This will transform even if the backslash isn't followed by an escape,
		// but keep it simple for now.
		transformedInput, changed := doEscapeSeqDecode(input, i)
		return transformedInput, changed, nil
	}
	return input, false, nil
}

func doEscapeSeqDecode(input string, pos int) (string, bool) {
	inputLen := len(input)
	data := []byte(input)
	changed := false
	d := pos
	i := pos

	for i < inputLen {
		if (input[i] == '\\') && (i+1 < inputLen) {
			var (
				c  byte
				ok = true
			)

			switch input[i+1] {
			case 'a':
				c = '\a'
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'v':
				c = '\v'
			case '\\':
				c = '\\'
			case '?':
				c = '?'
			case '\'':
				c = '\''
			case '"':
				c = '"'
			default:
				ok = false
			}

			if ok {
				data[d] = c
				d += 1
				i += 2
				changed = true
				continue
			}

			/* Hexadecimal: \xH or \xHH. ModSecurity v2 and v3 decode only
			 * \xHH; the one-digit form here and the \u and \U forms below
			 * follow seclang-spec S014. */
			if input[i+1] == 'x' || input[i+1] == 'X' {
				if b, n, ok := decodeHexByte(input[i+2:]); ok {
					data[d] = b
					d += 1
					i += 2 + n
					changed = true
					continue
				}
			}

			/* Unicode code point: \uH to \uHHHH, \UH to \UHHHHHHHH. */
			if input[i+1] == 'u' || input[i+1] == 'U' {
				maxDigits := 4
				if input[i+1] == 'U' {
					maxDigits = 8
				}
				if r, n, ok := decodeCodePoint(input[i+2:], maxDigits); ok {
					// The encoded form is never longer than the escape it
					// replaces, so it fits in place.
					d += utf8.EncodeRune(data[d:], r)
					i += 2 + n
					changed = true
					continue
				}
			}

			if isODigit(input[i+1]) { /* Octal. */
				j := 2
				for j < 4 && i+j < inputLen && isODigit(input[i+j]) {
					j += 1
				}

				// Up to 3 octal digits are consumed (\0 - \777), so the value may
				// not fit in a byte: it has to be parsed with a wider bit size and
				// then truncated to its low byte, mirroring the `strtol(...) & 0xFF`
				// of Modsec implementation. Parsing it directly as an 8 bit
				// value would make strconv return an out of range error along with
				// the saturated value 0xff, corrupting every sequence above \377.
				bc, _ := strconv.ParseUint(input[i+1:i+j], 8, 16)
				data[d] = byte(bc)
				d += 1
				i += j
				changed = true
				continue
			}

			/* Didn't recognise encoding, copy raw bytes. */
			data[d] = input[i+1]
			d++
			i += 2
			changed = true
		} else {
			/* Input character not a backslash, copy it. */
			data[d] = input[i]
			d++
			i++
		}
	}
	return utils.WrapUnsafe(data[:d]), changed
}

// decodeHexByte decodes the one or two hex digits (greedy) that follow `\x`.
// It returns the byte and the number of input bytes consumed after the `x`.
func decodeHexByte(s string) (byte, int, bool) {
	if len(s) == 0 || !utils.ValidHex(s[0]) {
		return 0, 0, false
	}
	if len(s) > 1 && utils.ValidHex(s[1]) {
		return utils.X2c(s), 2, true
	}
	return xsingle2c(s[0]), 1, true
}

// decodeCodePoint decodes one to maxDigits hex digits (greedy) as a Unicode
// code point. It fails when there is no digit, or when the value has no UTF-8
// form (a surrogate or a value above U+10FFFF).
func decodeCodePoint(s string, maxDigits int) (rune, int, bool) {
	var v rune
	j := 0
	for j < maxDigits && j < len(s) && utils.ValidHex(s[j]) {
		v = v<<4 | rune(xsingle2c(s[j]))
		j++
	}
	if j == 0 || !utf8.ValidRune(v) {
		return 0, 0, false
	}
	return v, j, true
}

func isODigit(c byte) bool {
	return (c >= '0') && (c <= '7')
}
