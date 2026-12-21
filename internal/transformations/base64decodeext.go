// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0
package transformations

// base64decodeext decodes a Base64-encoded string. Unlike base64Decode, it uses a
// forgiving implementation that skips invalid characters such as whitespace and "."
// instead of stopping at them.
//
// The padding character "=" is also skipped wherever it appears, and decoding continues
// as one stream, as PHP's base64_decode does. For example, "=PHNjcmlwdD4=" decodes to
// "<script>".
func base64decodeext(data string) (string, bool, error) {
	res := doBase64decode(data, true)
	return res, true, nil
}
