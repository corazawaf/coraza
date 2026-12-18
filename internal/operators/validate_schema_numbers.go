//go:build !tinygo && !coraza.disabled_operators.validateSchema

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// maxExactFloat is 2^53, from which on a float64 no longer holds every integer.
const maxExactFloat = float64(1 << 53)

// bigNumbers maps each float64 at or above 2^53 in magnitude to the exact
// spellings of the schema numbers that round to it.
type bigNumbers map[float64][]string

// maxExactNumberLen bounds the spellings compared exactly; longer ones fall
// back to float64 comparison.
const maxExactNumberLen = 512

// canonicalNumber returns one text for every spelling of the same value
// (1e16, 10000000000000000 and 10000000000000000.0 agree). Only numbers that
// parse to a finite float64 reach it, so the exponent is bounded.
func canonicalNumber(s string, f float64) string {
	if len(s) <= maxExactNumberLen {
		if r, ok := new(big.Rat).SetString(s); ok {
			return r.RatString()
		}
	}
	return "f:" + strconv.FormatFloat(f, 'g', -1, 64)
}

// collectBigNumbers lists the schema numbers that a float64 cannot tell apart
// from their neighbours.
func collectBigNumbers(schema []byte) bigNumbers {
	dec := json.NewDecoder(bytes.NewReader(schema))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	out := bigNumbers{}
	var walk func(any)
	walk = func(n any) {
		switch t := n.(type) {
		case map[string]any:
			for _, c := range t {
				walk(c)
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		case json.Number:
			f, err := strconv.ParseFloat(string(t), 64)
			if err != nil || math.Abs(f) < maxExactFloat || math.IsInf(f, 0) {
				return
			}
			c := canonicalNumber(string(t), f)
			for _, e := range out[f] {
				if e == c {
					return
				}
			}
			out[f] = append(out[f], c)
		}
	}
	walk(v)
	return out
}

// decodeExact decodes data like json.Unmarshal into an any, but a number that
// rounds to the same float64 as a schema number without being equal to it
// reports ok=false. The schema library compares numbers as float64, so it
// would accept that number as the schema one.
func (b bigNumbers) decodeExact(data string) (v any, ok bool) {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return b.convert(v)
}

func (b bigNumbers) convert(n any) (any, bool) {
	switch t := n.(type) {
	case map[string]any:
		for k, c := range t {
			nc, ok := b.convert(c)
			if !ok {
				return nil, false
			}
			t[k] = nc
		}
	case []any:
		for i, c := range t {
			nc, ok := b.convert(c)
			if !ok {
				return nil, false
			}
			t[i] = nc
		}
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return nil, false
		}
		if want, hit := b[f]; hit {
			c := canonicalNumber(string(t), f)
			for _, e := range want {
				if e == c {
					return f, true
				}
			}
			return nil, false
		}
		return f, true
	}
	return n, true
}
