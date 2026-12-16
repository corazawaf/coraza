// Copyright 2022 Juan Pablo Tosso
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expstrs or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package transformations

import (
	"strconv"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/internal/strings"
)

func utf8ToUnicode(str string) (string, bool, error) {
	for i, c := range str {
		if c >= utf8.RuneSelf {
			res, changed := doUTF8ToUnicode(str, i)
			if !changed {
				return str, false, nil
			}
			return res, true, nil
		}
	}
	return str, false, nil
}

func doUTF8ToUnicode(input string, pos int) (string, bool) {
	// Preallocate to length of input, the encoded string will be at least
	// as long.
	res := make([]byte, pos, len(input))
	copy(res, input[0:pos])
	changed := false

	for i := pos; i < len(input); {
		c, size := utf8.DecodeRuneInString(input[i:])
		overlong := false
		if c == utf8.RuneError && size == 1 {
			// Overlong form: escape the value it encodes, the same as any
			// other non-ASCII character, instead of passing through the
			// bytes it would otherwise decode to.
			if oc, osize := decodeOverlong(input[i:]); osize > 0 {
				c, size, overlong = oc, osize, true
			}
		}
		switch {
		case c < utf8.RuneSelf && !overlong:
			res = append(res, byte(c))
		case c == utf8.RuneError && size == 1:
			// not valid UTF-8: keep the byte as is
			res = append(res, input[i])
		default:
			changed = true
			cHexLen := numHexDigits(c)
			res = append(res, '%', 'u')
			// Pad to 4 characters
			for j := 0; j < 4-cHexLen; j++ {
				res = append(res, '0')
			}
			res = strconv.AppendUint(res, uint64(c), 16)
		}
		i += size
	}

	return strings.WrapUnsafe(res), changed
}

// decodeOverlong decodes an overlong two-, three- or four-byte sequence at
// the start of s, one that encodes a value a shorter form could hold. It
// returns a size of 0 when s does not start with one.
func decodeOverlong(s string) (rune, int) {
	cont := func(n int) bool {
		if len(s) < n {
			return false
		}
		for k := 1; k < n; k++ {
			if s[k]&0xc0 != 0x80 {
				return false
			}
		}
		return true
	}
	switch {
	case (s[0] == 0xc0 || s[0] == 0xc1) && cont(2):
		return rune(s[0]&0x1f)<<6 | rune(s[1]&0x3f), 2
	case s[0] == 0xe0 && len(s) > 1 && s[1] < 0xa0 && cont(3):
		return rune(s[1]&0x3f)<<6 | rune(s[2]&0x3f), 3
	case s[0] == 0xf0 && len(s) > 1 && s[1] < 0x90 && cont(4):
		return rune(s[1]&0x3f)<<12 | rune(s[2]&0x3f)<<6 | rune(s[3]&0x3f), 4
	}
	return 0, 0
}

func numHexDigits(c rune) int {
	switch {
	case c <= 0xf:
		return 1
	case c <= 0xff:
		return 2
	case c <= 0xfff:
		return 3
	}
	return 4
}
