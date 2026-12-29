// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0
package transformations

// base64decodeext decodes a Base64-encoded string. Like base64Decode, it skips
// every byte outside the alphabet, such as whitespace and ".", and keeps decoding.
//
// The padding character "=" is also skipped wherever it appears, and decoding continues
// as one stream, as PHP's base64_decode does. For example, "=PHNjcmlwdD4=" decodes to
// "<script>".
//
// Unlike base64Decode, it also reads the base64url digits "-" and "_"
// (RFC 4648 section 5) as 62 and 63, next to "+" and "/", so base64url data such as
// JWT segments decodes.
func base64decodeext(data string) (string, bool, error) {
	res := doBase64decode(data, true)
	return res, true, nil
}
