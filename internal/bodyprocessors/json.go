// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/tidwall/gjson"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
)

type jsonBodyProcessor struct{}

var _ plugintypes.BodyProcessor = &jsonBodyProcessor{}

func (js *jsonBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, bpo plugintypes.BodyProcessorOptions) error {
	// Read the entire body into memory for two purposes:
	// 1. Store raw JSON in TX variables for operators like @validateSchema
	// 2. Parse and flatten for ARGS_POST collection
	s := strings.Builder{}
	if _, err := io.Copy(&s, reader); err != nil {
		return err
	}
	ss := s.String()
	// Process with recursion limit
	col := v.ArgsPost()
	// Only a body cut by SecRequestBodyLimit under ProcessPartial
	// (INBOUND_DATA_ERROR=1) may end before the JSON document does.
	cutByLimit := v.InboundDataError() != nil && v.InboundDataError().Get() == "1"
	data, truncated, err := readJSONCut(ss, bpo.RequestBodyRecursionLimit, bpo.ArgumentLimit, cutByLimit)
	// The collection is populated before checking the error to still perform a best effort inspection of the payload.
	//
	// Add, not SetIndex: col is case-insensitive by default (and RESPONSE_ARGS
	// always is, regardless of build tags), so two flattened keys that differ
	// only by case -- e.g. "json.account.role" and "json.account.Role" --
	// fold to the same collection entry. SetIndex(key, i, value) lets each
	// one's independent index-0 write silently overwrite the other, since
	// neither call knows about the other key. Add always appends, so both
	// values survive under the collision exactly like a same-case collision
	// already does. See GHSA-5gj4-9gm7-2fx2.
	for key, values := range data {
		for _, value := range values {
			col.Add(key, value)
		}
	}
	if truncated {
		v.ArgumentsLimitReached().(*collections.Single).Set("1")
	}
	if err != nil {
		return err
	}

	// Store the raw JSON in the TX variable for validateSchema
	// This is needed because RequestBody is a Single interface without a Set method
	if txVar := v.TX(); txVar != nil {
		// Store the content type and raw body
		txVar.Set("json_request_body", []string{ss})
	}

	return nil
}

func (js *jsonBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, bpo plugintypes.BodyProcessorOptions) error {
	// Read the entire body to store it and process it
	s := strings.Builder{}
	if _, err := io.Copy(&s, reader); err != nil {
		return err
	}
	ss := s.String()
	// Process with recursion limit
	col := v.ResponseArgs()
	// Only a body cut by SecResponseBodyLimit under ProcessPartial
	// (OUTBOUND_DATA_ERROR=1) may end before the JSON document does.
	cutByLimit := v.OutboundDataError() != nil && v.OutboundDataError().Get() == "1"
	data, truncated, err := readJSONCut(ss, bpo.ResponseBodyRecursionLimit, bpo.ArgumentLimit, cutByLimit)
	// The collection is populated before checking the error to still perform a best effort inspection of the payload.
	// See the comment in ProcessRequest: Add rather than SetIndex avoids a
	// case-insensitive collision silently overwriting one value (GHSA-5gj4-9gm7-2fx2).
	for key, values := range data {
		for _, value := range values {
			col.Add(key, value)
		}
	}
	if truncated {
		v.ArgumentsLimitReached().(*collections.Single).Set("1")
	}
	if err != nil {
		return err
	}

	// Store the raw JSON in the TX variable for validateSchema
	// This is needed because ResponseBody is a Single interface without a Set method
	if txVar := v.TX(); txVar != nil && v.ResponseBody() != nil {
		// Store the content type and raw body
		txVar.Set("json_response_body", []string{ss})
	}

	return nil
}

// flattenBytesFactor bounds the flattened form relative to the body that
// produced it. SecArgumentsLimit counts entries, not bytes, and the flattened
// key is the full path rewritten for every leaf, so memory grows with
// depth x leaves while the entry count grows only with leaves. A body that
// stays comfortably under the argument limit can therefore still retain many
// times its own size: a 34 KB body of long paths measured 1.6 MB of keys at
// 999 arguments, roughly 48x, with no limit reached and no flag set.
//
// The factor is a judgement call rather than a derived number. Eight leaves
// room for genuinely nested documents -- measured well under 2x on ordinary
// API payloads -- while stopping the amplification well before it matters.
const flattenBytesFactor = 8

// flattenBytesFloor keeps small bodies unaffected, where the keys legitimately
// outweigh the input: a list of short values repeats its key for every
// element, so {"selected_product_ids":[1,...,150]} is 518 bytes and flattens
// to 4.6 KB, nine times its size. 64 KiB holds SecArgumentsLimit's default of
// 1000 entries at 64 bytes each, and bounds what a body under 8 KiB can retain
// in absolute terms.
const flattenBytesFloor = 64 << 10

// flattenBytesPerEntry is the path length allowed per entry when capping, in
// absolute terms, how far the flattened form may outgrow the body.
const flattenBytesPerEntry = 512

// errFlattenBudget stops the walk once the flattened form outgrows its budget.
var errFlattenBudget = errors.New("flattened json exceeds its byte budget")

// readJSON flattens s into a map[string][]string, stopping once argumentLimit
// values have been collected (argumentLimit <= 0 means no limit). Without
// this, a small body decoding to a wide flat structure (e.g. a JSON array of
// millions of scalars) grows this map -- and, through it, ARGS_POST/
// RESPONSE_ARGS -- without bound regardless of SecArgumentsLimit, exhausting
// memory on a single request. See GHSA-3ww9-vw83-9w5x.
//
// Array-length entries have their own cap of argumentLimit. truncated reports
// either cap; outgrowing the byte budget is an error, since raising
// SecArgumentsLimit does not help with it.
func readJSON(s string, maxRecursion int, argumentLimit int) (res map[string][]string, truncated bool, err error) {
	return readJSONCut(s, maxRecursion, argumentLimit, false)
}

func readJSONCut(s string, maxRecursion int, argumentLimit int, cutByLimit bool) (res map[string][]string, truncated bool, err error) {
	res = make(map[string][]string)
	key := []byte("json")

	byteBudget := max(len(s)*flattenBytesFactor, flattenBytesFloor)
	// Entries are bounded by argumentLimit, so what repeating paths adds does
	// not grow with the body; cap the extra in absolute terms.
	if argumentLimit > 0 {
		byteBudget = min(byteBudget, len(s)+2*argumentLimit*flattenBytesPerEntry)
	}

	// The walk runs before the validity check on purpose: a body with a valid
	// prefix still populates ARGS on a best-effort basis, which rules can act
	// on even though an error is returned (see the best-effort tests, and
	// corazawaf/coraza#1615). What that ordering must not do is spend
	// unbounded time and memory flattening a body that is about to be
	// rejected -- byteBudget is what keeps that walk short.
	json := gjson.Parse(s)
	usedBytes := 0
	// argCount tracks the total number of values collected, not len(res):
	// a key collision (see GHSA-5gj4-9gm7-2fx2) appends more than one value
	// under the same flattened key, so counting distinct keys would let
	// SecArgumentsLimit undercount and admit more values than configured.
	argCount := 0
	// lenCount counts array-length entries apart from argCount, so they do
	// not use up SecArgumentsLimit.
	lenCount := 0
	truncated, err = readItems(json, key, maxRecursion, argumentLimit, byteBudget, &usedBytes, &argCount, &lenCount, res)
	if errors.Is(err, errFlattenBudget) {
		return res, truncated, fmt.Errorf("flattened form exceeds the %d byte budget for a %d byte body", byteBudget, len(s))
	}
	if err != nil {
		return res, truncated, err
	}
	// readItems's own recursion guard never fires when argumentLimit
	// truncates the walk before it reaches a deeply nested tail:
	// the ForEach loop stops (truncated=true, err=nil) without ever
	// recursing into that tail, so maxRecursion is never checked against it.
	// gjson.Valid recurses with no depth bound at all (validany ->
	// validarray/validobject in gjson v1.18.0), so calling it unconditionally
	// on such a tail crashes the process with an unrecoverable
	// "fatal error: stack overflow" -- see GHSA-6gcq-wc29-5xf2. This iterative
	// check bounds that recursion before Valid ever runs.
	if jsonNestingExceedsLimit(s, maxRecursion) {
		return res, truncated, errors.New("max recursion reached while reading json object")
	}
	if (cutByLimit && !validJSONPrefix(s)) || (!cutByLimit && !gjson.Valid(s)) {
		return res, truncated, errors.New("invalid JSON")
	}
	return res, truncated, nil
}

// validJSONPrefix reports whether s is valid JSON or a valid prefix of one
// cut short at EOF under ProcessPartial.
func validJSONPrefix(s string) bool {
	if len(s) == 0 {
		return false
	}
	const (
		stateValue = iota
		stateObjectKey
		stateObjectColon
		stateAfterValue
	)
	var stackBuf [64]byte
	stack := stackBuf[:0]
	state := stateValue
	allowClose := false
	for i := 0; ; {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if i == len(s) {
			return true
		}
		c := s[i]
		if allowClose && c == stack[len(stack)-1] {
			stack = stack[:len(stack)-1]
			i++
			state, allowClose = stateAfterValue, false
			continue
		}
		allowClose = false
		var ok bool
		switch state {
		case stateValue:
			switch c {
			case '{':
				stack = append(stack, '}')
				i++
				state, allowClose = stateObjectKey, true
				continue
			case '[':
				stack = append(stack, ']')
				i++
				allowClose = true
				continue
			case '"':
				i, ok = scanJSONStringPrefix(s, i+1)
			case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				i, ok = scanJSONNumberPrefix(s, i)
			case 't':
				i, ok = scanJSONLiteralPrefix(s, i, "true")
			case 'f':
				i, ok = scanJSONLiteralPrefix(s, i, "false")
			case 'n':
				i, ok = scanJSONLiteralPrefix(s, i, "null")
			default:
				return false
			}
			if !ok {
				return false
			}
			state = stateAfterValue
		case stateObjectKey:
			if c != '"' {
				return false
			}
			if i, ok = scanJSONStringPrefix(s, i+1); !ok {
				return false
			}
			state = stateObjectColon
		case stateObjectColon:
			if c != ':' {
				return false
			}
			i++
			state = stateValue
		case stateAfterValue:
			if len(stack) == 0 {
				return false
			}
			top := stack[len(stack)-1]
			switch c {
			case top:
				stack = stack[:len(stack)-1]
				i++
			case ',':
				i++
				state = stateValue
				if top == '}' {
					state = stateObjectKey
				}
			default:
				return false
			}
		}
	}
}

func scanJSONStringPrefix(s string, i int) (int, bool) {
	for ; i < len(s); i++ {
		switch s[i] {
		case '"':
			return i + 1, true
		case '\\':
			i++
			if i == len(s) {
				return i, true
			}
			switch s[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				for range 4 {
					i++
					if i == len(s) {
						return i, true
					}
					if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
						return i, false
					}
				}
			default:
				return i, false
			}
		default:
			if s[i] < ' ' {
				return i, false
			}
		}
	}
	return i, true
}

func scanJSONNumberPrefix(s string, i int) (int, bool) {
	digits := func() bool {
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i > start || i == len(s)
	}
	if s[i] == '-' {
		i++
		if i == len(s) {
			return i, true
		}
	}
	if s[i] == '0' {
		i++
	} else if !digits() {
		return i, false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if !digits() {
			return i, false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if !digits() {
			return i, false
		}
	}
	return i, true
}

func scanJSONLiteralPrefix(s string, i int, lit string) (int, bool) {
	n := min(len(s)-i, len(lit))
	if s[i:i+n] != lit[:n] {
		return i, false
	}
	return i + n, true
}

// jsonNestingExceedsLimit reports whether s, read as raw JSON text, ever
// nests object/array containers deeper than limit. It is a single pass over
// the bytes with a depth counter -- no recursion -- so unlike gjson.Valid's
// recursive descent it cannot itself stack-overflow regardless of how deep
// (or how long) the input actually nests. It does not fully validate JSON
// syntax; that is still gjson.Valid's job once nesting is known to be safe.
func jsonNestingExceedsLimit(s string, limit int) bool {
	depth := 0
	inString := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > limit {
				return true
			}
		case '}', ']':
			depth--
		}
	}
	return false
}

// Transform JSON to a map[string][]string.
// It walks the text once with an explicit stack of open containers.
// The nesting limit is maxRecursion.
// Example input: {"data": {"name": "John", "age": 30}, "items": [1,2,3]}
// Example output: map[string][]string{"json.data.name": {"John"}, "json.data.age": {"30"}, "json.items.0": {"1"}, "json.items.1": {"2"}, "json.items.2": {"3"}}
// Example input: [{"data": {"name": "John", "age": 30}, "items": [1,2,3]}]
// Example output: map[string][]string{"json.0.data.name": {"John"}, "json.0.data.age": {"30"}, "json.0.items.0": {"1"}, "json.0.items.1": {"2"}, "json.0.items.2": {"3"}}
//
// A nested path and a literal property name can flatten to the identical
// string (e.g. {"account":{"role":"x"}} and {"account.role":"y"} both
// produce "json.account.role"). Values are appended rather than overwritten
// on such a collision, so every value stays visible to rule inspection
// instead of a later property silently erasing an earlier one -- see
// GHSA-5gj4-9gm7-2fx2. The flattened key text itself is left unescaped:
// CRS rules such as 944130 match suspicious literal property names (e.g.
// Java class names used in deserialization attacks) as a substring of the
// generated key, and escaping would break that detection for the common,
// non-colliding case.
// readItems walks json with a single forward pass and an explicit stack of
// open containers, so no call stack frame is spent per nesting level.
func readItems(json gjson.Result, objKey []byte, maxRecursion int, argumentLimit int, byteBudget int, usedBytes *int, argCount *int, lenCount *int, res map[string][]string) (truncated bool, err error) {
	limitHit := func() bool { return argumentLimit > 0 && *argCount >= argumentLimit }
	if limitHit() {
		return true, nil
	}
	if maxRecursion <= 0 {
		// We reached the limit of nesting we want to handle. This protects against
		// DoS attacks using deeply nested JSON structures (e.g., {"a":{"a":{"a":...}}}).
		return false, errors.New("max recursion reached while reading json object")
	}
	if !json.Exists() {
		return false, nil
	}

	// leaf stores one value under objKey; it is checked per leaf, not only on
	// entry, because a wide container is walked without re-entering the function.
	//
	// A nested path and a literal property name can flatten to the identical
	// string (e.g. {"account":{"role":"x"}} and {"account.role":"y"} both
	// produce "json.account.role"). Values are appended rather than overwritten
	// on such a collision, so every value stays visible to rule inspection
	// instead of a later property silently erasing an earlier one -- see
	// GHSA-5gj4-9gm7-2fx2.
	leaf := func(val string) error {
		k := string(objKey)
		fk := foldedKey(k)
		cost := len(k) + len(val)
		if fk != k {
			cost += len(fk) + len(val)
		}
		if byteBudget > 0 && *usedBytes+cost > byteBudget {
			// The flattened form has outgrown its budget; see flattenBytesFactor.
			return errFlattenBudget
		}
		res[k] = append(res[k], val)
		*usedBytes += len(k) + len(val)
		*argCount++
		if fk != k {
			res[fk] = append(res[fk], val)
			*usedBytes += len(fk) + len(val)
			*argCount++
		}
		return nil
	}
	// writeLen stores an array's element count under objKey. It needs both
	// guards since it runs after the members; see GHSA-6r3q-mjv7-xr8m.
	// Hitting the cap still sets truncated, so [{}] padding cannot hide a later array's length.
	writeLen := func(n int) (bool, error) {
		if argumentLimit > 0 && *lenCount >= argumentLimit {
			return true, nil
		}
		lenStr := strconv.Itoa(n)
		k := string(objKey)
		fk := foldedKey(k)
		cost := len(k) + len(lenStr)
		if fk != k {
			cost += len(fk) + len(lenStr)
		}
		if byteBudget > 0 && *usedBytes+cost > byteBudget {
			return false, errFlattenBudget
		}
		res[k] = append(res[k], lenStr)
		*usedBytes += len(k) + len(lenStr)
		*lenCount++
		if fk != k {
			res[fk] = append(res[fk], lenStr)
			*usedBytes += len(fk) + len(lenStr)
			*lenCount++
		}
		return false, nil
	}
	scalar := func(r gjson.Result) string {
		switch r.Type {
		case gjson.String:
			return r.Str
		case gjson.Null:
			return ""
		}
		return r.Raw
	}

	if json.Type != gjson.JSON {
		// A scalar document is handed over as its own single element.
		objKey = append(objKey, ".0"...)
		if err := leaf(scalar(json)); err != nil {
			return false, err
		}
		objKey = objKey[:len(objKey)-2]
		return writeLen(1)
	}

	// One forward pass with an explicit stack of open containers, so every
	// byte is read once whatever the nesting depth.
	type frame struct {
		keyLen    int
		isObject  bool
		arrayLen  int
		truncated bool
		// hasMember is set once the container holds any member.
		hasMember bool
	}
	s := json.Raw
	n := len(s)
	i := strings.IndexAny(s, "{[")
	stack := []frame{{keyLen: len(objKey), isObject: s[i] == '{'}}
	i++
	// anyTruncated reports whether a cap was hit in any open container; it is
	// what an error return carries.
	anyTruncated := func() bool {
		for _, f := range stack {
			if f.truncated {
				return true
			}
		}
		return false
	}
	// pop closes the innermost container and writes its array length.
	pop := func() error {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		objKey = objKey[:f.keyLen]
		if f.arrayLen > 0 && !f.truncated {
			t, err := writeLen(f.arrayLen)
			if err != nil {
				return err
			}
			f.truncated = t
		}
		// An object member whose value is {} or [] has no leaf below it, so
		// its name would reach no variable. Record its own path with an
		// empty value so that rules on argument names see it.
		if !f.hasMember && len(stack) > 0 && stack[len(stack)-1].isObject {
			if err := leaf(""); err != nil {
				return err
			}
		}
		if len(stack) == 0 {
			truncated = f.truncated
			return nil
		}
		p := &stack[len(stack)-1]
		p.truncated = p.truncated || f.truncated
		objKey = objKey[:p.keyLen]
		return nil
	}
	for len(stack) > 0 {
		f := &stack[len(stack)-1]
		nested := len(stack) > 1
		closed := false
		var key string
		if f.isObject {
			for i < n && s[i] != '"' {
				if nested && (s[i] == '}' || s[i] == ']') {
					closed = true
					break
				}
				i++
			}
			if !closed && i < n {
				k := gjson.Parse(s[i:])
				if !isClosedJSONString(k.Raw) {
					i = n
				} else {
					key = k.Str
					i += len(k.Raw)
				}
			}
		}
		// Find the start of the value; stray bytes are skipped.
		isContainer := false
		for !closed && i < n {
			c := s[i]
			if c == '{' || c == '[' {
				isContainer = true
				break
			}
			if c == '"' || c == '-' || c == '+' || (c >= '0' && c <= '9') || c == 't' || c == 'f' || c == 'n' || c == 'i' || c == 'I' || c == 'N' {
				break
			}
			if nested && (c == '}' || c == ']') {
				closed = true
				break
			}
			i++
		}
		if closed {
			i++
			if err := pop(); err != nil {
				return anyTruncated(), err
			}
			continue
		}
		if i >= n {
			for len(stack) > 0 {
				if err := pop(); err != nil {
					return anyTruncated(), err
				}
			}
			break
		}
		var v gjson.Result
		if !isContainer {
			v = gjson.Parse(s[i:])
			if !v.Exists() || (v.Type == gjson.String && !isClosedJSONString(v.Raw)) {
				// Unreadable token: stop, as the reader of a truncated body would.
				i = n
				continue
			}
		}
		if limitHit() {
			return true, nil
		}
		f.hasMember = true
		objKey = append(objKey, '.')
		if f.isObject {
			objKey = append(objKey, key...)
		} else {
			objKey = strconv.AppendInt(objKey, int64(f.arrayLen), 10)
			f.arrayLen++
		}
		if isContainer {
			if len(stack)+1 > maxRecursion {
				return anyTruncated(), errors.New("max recursion reached while reading json object")
			}
			stack = append(stack, frame{keyLen: len(objKey), isObject: s[i] == '{'})
			i++
			continue
		}
		i += len(v.Raw)
		if err := leaf(scalar(v)); err != nil {
			return anyTruncated(), err
		}
		objKey = objKey[:f.keyLen]
	}
	return truncated, nil
}

// isClosedJSONString reports whether raw begins and ends with an unescaped
// double quote, distinguishing closed strings ("x\\") from truncated ones
// ending in an escaped quote ("x\" or "x\\\").
func isClosedJSONString(raw string) bool {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return false
	}
	backslashes := 0
	for i := len(raw) - 2; i > 0 && raw[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 0
}

var asciiFolder = strings.NewReplacer("\u017f", "s", "\u212a", "k")

// foldedKey returns k with U+017F (long s) and U+212A (Kelvin sign) written as
// s and k, the only non-ASCII letters Go's JSON decoder matches to ASCII ones.
func foldedKey(k string) string {
	ascii := true
	for i := 0; i < len(k); i++ {
		if k[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return k
	}
	return asciiFolder.Replace(k)
}

func init() {
	RegisterBodyProcessor("json", func() plugintypes.BodyProcessor {
		return &jsonBodyProcessor{}
	})
}
