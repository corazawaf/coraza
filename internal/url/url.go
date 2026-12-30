// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package url

import (
	"strings"
)

// KeyValue holds a single parsed key-value pair in parse order.
type KeyValue struct {
	Key      string
	Value    string
	RawKey   string
	RawValue string
}

// ParseQuery parses the URL-encoded query string and returns the corresponding
// map, plus whether parsing stopped early because limit was reached (limit <= 0
// means no limit). Stopping the parse itself, rather than only capping what a
// caller later copies out of the result, matters because building the full
// map is what actually spends the memory: a query string with millions of
// pairs (repeated key or not) would otherwise allocate for every single one
// of them before any caller-side limit ever got a chance to run. See
// GHSA-3ww9-vw83-9w5x. limit counts total pairs parsed, not distinct keys, so
// it isn't fooled by many values crammed under one repeated key either.
// It takes separators as parameter, for example: & or ; or &;
func ParseQuery(query string, separator byte, limit int) (result map[string][]string, truncated bool) {
	return doParseQuery(query, separator, true, limit)
}

// ParseQueryRaw splits a URL-encoded query string into key/value pairs
// WITHOUT percent-decoding, preserving the original wire-format encoding.
func ParseQueryRaw(query string, separator byte, limit int) (result map[string][]string, truncated bool) {
	return doParseQuery(query, separator, false, limit)
}

// ParseQueryBoth parses a URL-encoded query string in a single pass and returns
// both the decoded (cooked) and raw (non-decoded) key/value maps, plus whether
// parsing stopped early because limit was reached.
func ParseQueryBoth(query string, separator byte, limit int) (decoded map[string][]string, raw map[string][]string, truncated bool) {
	n := strings.Count(query, string(separator)) + 1
	decoded = make(map[string][]string, n)
	raw = make(map[string][]string, n)
	total := 0
	for query != "" {
		key := query
		if i := strings.IndexByte(key, separator); i >= 0 {
			key, query = key[:i], key[i+1:]
		} else {
			query = ""
		}
		if key == "" {
			continue
		}
		if limit > 0 && total >= limit {
			return decoded, raw, true
		}
		value := ""
		if i := strings.IndexByte(key, '='); i >= 0 {
			key, value = key[:i], key[i+1:]
		}
		raw[key] = append(raw[key], value)
		dk := queryUnescape(key)
		decoded[dk] = append(decoded[dk], queryUnescape(value))
		total++
	}
	return decoded, raw, false
}

// ParseQueryOrdered parses the URL-encoded query string and returns key-value
// pairs in the order they appear in the input, plus whether parsing stopped
// early because limit was reached (limit <= 0 means no limit; see ParseQuery
// for why the parse itself, not just a later copy, is what needs to stop).
// The order is important for deterministic behavior when an argument limit
// is enforced.
func ParseQueryOrdered(query string, separator byte, limit int) (result []KeyValue, truncated bool) {
	for query != "" {
		key := query
		if i := strings.IndexByte(key, separator); i >= 0 {
			key, query = key[:i], key[i+1:]
		} else {
			query = ""
		}
		if key == "" {
			continue
		}
		// Checked after the empty-key skip, right before a pair is actually
		// added: checking above it would report truncation for a trailing
		// separator once the limit was reached, even though nothing more was
		// going to be dropped (e.g. "a=1&b=2&&" with limit=2).
		if limit > 0 && len(result) >= limit {
			return result, true
		}
		value := ""
		if i := strings.IndexByte(key, '='); i >= 0 {
			key, value = key[:i], key[i+1:]
		}
		rawKey, rawValue := key, value
		key = queryUnescape(key)
		value = queryUnescape(value)
		result = append(result, KeyValue{
			Key:      key,
			Value:    value,
			RawKey:   rawKey,
			RawValue: rawValue,
		})
	}
	return result, false
}

func doParseQuery(query string, separator byte, urlUnescape bool, limit int) (m map[string][]string, truncated bool) {
	m = make(map[string][]string)
	total := 0
	for query != "" {
		key := query
		if i := strings.IndexByte(key, separator); i >= 0 {
			key, query = key[:i], key[i+1:]
		} else {
			query = ""
		}
		if key == "" {
			continue
		}
		// See the matching comment in ParseQueryOrdered: checked after the
		// empty-key skip so a trailing separator at the limit doesn't report
		// truncation for a pair that was never going to be added.
		if limit > 0 && total >= limit {
			return m, true
		}
		value := ""
		if i := strings.IndexByte(key, '='); i >= 0 {
			key, value = key[:i], key[i+1:]
		}
		if urlUnescape {
			key = queryUnescape(key)
			value = queryUnescape(value)
		}
		m[key] = append(m[key], value)
		total++
	}
	return m, false
}

// PercentDecode replaces every '%' followed by two hexadecimal digits with the byte
// they encode (RFC 3986, section 2.1), in one pass. Everything else is kept as is:
// '+', a '%' not followed by two hexadecimal digits and "%u" sequences. This is the
// decoding of the URI variables (REQUEST_URI, REQUEST_FILENAME); it is not form
// decoding, where '+' is a space.
func PercentDecode(input string) string {
	if strings.IndexByte(input, '%') == -1 {
		return input
	}
	return unescape(input, false)
}

// queryUnescape is a non-strict version of net/url.QueryUnescape.
func queryUnescape(input string) string {
	// Fast path: if no encoding characters are present, return input
	// without allocation. This is the common case for most parameter
	// names and many values.
	if strings.IndexByte(input, '%') < 0 && strings.IndexByte(input, '+') < 0 {
		return input
	}
	return unescape(input, true)
}

func unescape(input string, plusIsSpace bool) string {
	ilen := len(input)
	res := strings.Builder{}
	res.Grow(ilen)
	for i := 0; i < ilen; i++ {
		ci := input[i]
		if plusIsSpace && ci == '+' {
			res.WriteByte(' ')
			continue
		}
		if ci == '%' {
			if i+2 >= ilen {
				res.WriteByte(ci)
				continue
			}
			hi, ok := hexDigitToByte(input[i+1])
			if !ok {
				res.WriteByte(ci)
				continue
			}
			lo, ok := hexDigitToByte(input[i+2])
			if !ok {
				res.WriteByte(ci)
				continue
			}
			res.WriteByte(byte(hi<<4 | lo))
			i += 2
			continue
		}
		res.WriteByte(ci)
	}
	return res.String()
}

func hexDigitToByte(digit byte) (byte, bool) {
	switch {
	case digit >= '0' && digit <= '9':
		return digit - '0', true
	case digit >= 'a' && digit <= 'f':
		return digit - 'a' + 10, true
	case digit >= 'A' && digit <= 'F':
		return digit - 'A' + 10, true
	default:
		return 0, false
	}
}

var phpNameReplacer = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

// PHPName returns the key under which PHP files a parameter sent under the
// decoded name, or "" when PHP drops it.
func PHPName(name string) string {
	if i := strings.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimLeft(name, " ")
	index := strings.IndexByte(name, '[')
	if index == 0 {
		return ""
	}
	if index < 0 || strings.IndexByte(name[index:], ']') < 0 {
		return phpNameReplacer.Replace(name)
	}
	return phpNameReplacer.Replace(name[:index]) + name[index:]
}

// StripRawFragment drops a raw "#" and what follows it from the path of a request
// target, keeping the whole query, and reports whether it found one. A "#" in the
// query is left alone.
func StripRawFragment(uri string) (string, bool) {
	in := strings.IndexByte(uri, '#')
	if in == -1 {
		return uri, false
	}
	posRawQuery := strings.IndexByte(uri, '?')
	switch {
	case posRawQuery == -1:
		return uri[:in], true
	case in < posRawQuery:
		return uri[:in] + uri[posRawQuery:], true
	}
	return uri, true
}

// OriginFormTarget returns a target that starts with a URI scheme without the scheme
// and authority: "scheme://authority/path?query" and "scheme:/path?query" give
// "/path?query", "scheme:" and "scheme:?query" give "/" and "/?query", and a
// "scheme:rest" gives "rest", the path url.ParseRequestURI holds in Opaque. Any other
// target (origin form, "*") is returned unchanged. The authority ends at "/" or "?"
// (RFC 3986). It works on the text, so a target that url.ParseRequestURI rejects is
// cut the same way.
func OriginFormTarget(uri string) string {
	scheme, rest, ok := strings.Cut(uri, ":")
	if !ok || !isURIScheme(scheme) {
		return uri
	}
	authority, ok := strings.CutPrefix(rest, "//")
	if !ok {
		// No authority: the path and query follow the scheme ("http:/admin"), and
		// servers such as Go's net/http route the request by that path.
		if rest == "" || rest[0] == '?' {
			return "/" + rest
		}
		return rest
	}
	i := strings.IndexAny(authority, "/?")
	if i < 0 {
		return "/"
	}
	if authority[i] == '?' {
		// No path before the query: origin form has at least "/" (RFC 9112, 3.2.1).
		return "/" + authority[i:]
	}
	return authority[i:]
}

// ConnectTarget returns the target of a CONNECT request as Go's net/http reads it, and
// whether it is a bare authority ("host:port"), which has no path or query and is
// returned unchanged. A target that starts with "/" is returned unchanged; any other
// target is read as "http://" + target, and the request is routed by its path.
func ConnectTarget(uri string) (string, bool) {
	switch {
	case strings.HasPrefix(uri, "/"):
		return uri, false
	case strings.ContainsAny(uri, "/?"):
		return "http://" + uri, false
	}
	return uri, true
}

// isURIScheme reports whether s is a URI scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
func isURIScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}
