// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"strings"
)

var base64DecMap = []byte{
	127, 127, 127, 127, 127, 127, 127, 127, 127, 127,
	127, 127, 127, 127, 127, 127, 127, 127, 127, 127,
	127, 127, 127, 127, 127, 127, 127, 127, 127, 127,
	127, 127, 127, 127, 127, 127, 127, 127, 127, 127,
	127, 127, 127, 62, 127, 127, 127, 63, 52, 53,
	54, 55, 56, 57, 58, 59, 60, 61, 127, 127,
	127, 64, 127, 127, 127, 0, 1, 2, 3, 4,
	5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
	15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
	25, 127, 127, 127, 127, 127, 127, 26, 27, 28,
	29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
	39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
	49, 50, 51, 127, 127, 127, 127, 127,
}

// base64decode decodes a Base64-encoded string over the standard alphabet
// (RFC 4648 section 4). Padding is optional. Every byte outside the alphabet,
// '=', whitespace and NUL included, is skipped and decoding goes on as one
// stream, as Node's Buffer.from, Perl's decode_base64 and Python's b64decode
// do, so a stray byte cannot hide or cut short the value a rule inspects.
//
// The base64url digits '-' and '_' are outside the standard alphabet and are
// skipped too. That is the one difference from base64DecodeExt, which reads
// them as 62 and 63.
func base64decode(data string) (string, bool, error) {
	res := doBase64decode(data, false)
	return res, true, nil
}

// doBase64decode decodes the whole of src and skips every byte outside the
// alphabet. The 'url' flag also reads the base64url digits '-' and '_'
// (RFC 4648 section 5) as 62 and 63; without it they are bytes outside the
// alphabet.
func doBase64decode(src string, url bool) string {
	slen := len(src)
	if slen == 0 {
		return src
	}

	var n, x int
	var dst strings.Builder
	dst.Grow(slen)

	for i := range slen {
		currChar := src[i]

		// A '=' is skipped wherever it is and decoding keeps going as one
		// stream, so a '=' in front of or inside the value cannot hide what
		// comes after it. Trailing padding is unaffected: the leftover
		// characters are flushed after the loop.
		if currChar == '=' {
			continue
		}

		// base64DecodeExt reads the base64url digits (RFC 4648 §5) '-' and
		// '_' as '+' and '/', and still accepts '+' and '/', so base64url
		// data such as JWT segments decodes. base64Decode reads the standard
		// alphabet only, so '-' and '_' are skipped below like any other
		// byte outside it, as PHP, Python and Perl do.
		if url {
			switch currChar {
			case '-':
				currChar = '+'
			case '_':
				currChar = '/'
			}
		}

		decodedChar := byte(127)
		if currChar <= 127 {
			decodedChar = base64DecMap[currChar]
		}
		if decodedChar == 127 {
			// A byte outside the alphabet, including whitespace, NUL
			// and any byte > 127, is skipped and decoding goes on, as
			// real-world consumers (PHP's base64_decode, Node's
			// Buffer.from(..., 'base64')) do. Stopping here would let one
			// stray byte hide or cut short the decoded value.
			continue
		}

		x = (x << 6) | int(decodedChar&0x3F)
		n++
		if n == 4 {
			dst.WriteByte(byte(x >> 16))
			dst.WriteByte(byte(x >> 8))
			dst.WriteByte(byte(x))
			n = 0
			x = 0
		}
	}

	// Handle any remaining characters
	switch n {
	case 2:
		x <<= 12
		dst.WriteByte(byte(x >> 16))
	case 3:
		x <<= 6
		dst.WriteByte(byte(x >> 16))
		dst.WriteByte(byte(x >> 8))
	}

	return dst.String()
}
