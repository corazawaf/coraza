// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

const (
	deeplyNestedJSONObject = 15000
	maxRecursion           = 10000
)

var jsonTests = []struct {
	name string
	json string
	want map[string]string
	err  error
}{
	{
		name: "map",
		json: `
{
  "a": 1,
  "b": 2,
  "c": [
    1,
    2,
    3
  ],
  "d": {
    "a": {
      "b": 1
    }
  },
  "e": [
	  {"a": 1}
  ],
  "f": [
	  [
		  [
			  {"z": "abc"}
		  ]
	  ]
  ]
}
	`,
		want: map[string]string{
			"json.a":         "1",
			"json.b":         "2",
			"json.c":         "3",
			"json.c.0":       "1",
			"json.c.1":       "2",
			"json.c.2":       "3",
			"json.d.a.b":     "1",
			"json.e":         "1",
			"json.e.0.a":     "1",
			"json.f":         "1",
			"json.f.0":       "1",
			"json.f.0.0":     "1",
			"json.f.0.0.0.z": "abc",
		},
		err: nil,
	},
	{
		name: "array",
		json: `
[
    [
        [
            {
                "q": 1
            }
        ]
    ],
    {
        "a": 1,
        "b": 2,
        "c": [
            1,
            2,
            3
        ],
        "d": {
            "a": {
                "b": 1
            }
        },
        "e": [
            {
                "a": 1
            }
        ],
        "f": [
            [
                [
                    {
                        "z": "abc"
                    }
                ]
            ]
        ]
    }
]`,
		want: map[string]string{
			"json":             "2",
			"json.0":           "1",
			"json.0.0":         "1",
			"json.0.0.0.q":     "1",
			"json.1.a":         "1",
			"json.1.b":         "2",
			"json.1.c":         "3",
			"json.1.c.0":       "1",
			"json.1.c.1":       "2",
			"json.1.c.2":       "3",
			"json.1.d.a.b":     "1",
			"json.1.e":         "1",
			"json.1.e.0.a":     "1",
			"json.1.f":         "1",
			"json.1.f.0":       "1",
			"json.1.f.0.0":     "1",
			"json.1.f.0.0.0.z": "abc",
		},
		err: nil,
	},
	{
		name: "unbalanced_brackets",
		json: `{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a": 1 }}}}}}}}}}}}}}}}}}}}}}`,
		want: map[string]string{},
		err:  errors.New("invalid JSON"),
	},
	{
		name: "broken2",
		json: `{"test": 123, "test2": 456, "test3": [22, 44, 55], "test4": 3}`,
		want: map[string]string{
			"json.test3.0": "22",
			"json.test3.1": "44",
			"json.test3.2": "55",
			"json.test4":   "3",
			"json.test":    "123",
			"json.test2":   "456",
			"json.test3":   "3",
		},
		err: nil,
	},
	{
		name: "bomb",
		json: strings.Repeat(`{"a":`, deeplyNestedJSONObject) + "1" + strings.Repeat(`}`, deeplyNestedJSONObject),
		want: map[string]string{
			"json." + strings.Repeat(`a.`, deeplyNestedJSONObject-1) + "a": "1",
		},
		err: errors.New("max recursion reached while reading json object"),
	},
	{
		name: "empty_object",
		json: `{}`,
		want: map[string]string{},
	},
	{
		name: "null_and_boolean_values",
		json: `{"null": null, "true": true, "false": false}`,
		want: map[string]string{
			"json.null":  "",
			"json.true":  "true",
			"json.false": "false",
		},
	},
	{
		// A member whose value is an empty object or array keeps its name
		// visible to ARGS_NAMES. See GHSA-vcxm-4mjc-j679.
		name: "nested_empty",
		json: `{"a": {}, "b": [], "c": {"$nin": []}}`,
		want: map[string]string{"json.a": "", "json.b": "", "json.c.$nin": ""},
	},
	{
		// CRS rule 944130 matches suspicious literal Java class names (e.g.
		// "com.opensymphony.xwork2", a known Struts2/OGNL injection vector)
		// as a substring of the flattened key. Escaping literal dots to fix
		// GHSA-5gj4-9gm7-2fx2 would break this detection for the common,
		// non-colliding case, so the flattened key text must stay unescaped.
		name: "literal_dotted_key_stays_unescaped_when_it_does_not_collide",
		json: `{"com.opensymphony.xwork2": "test"}`,
		want: map[string]string{
			"json.com.opensymphony.xwork2": "test",
		},
	},
}

// TestReadJSONKeyCollisionPreservesBothValues is a dedicated function rather
// than a jsonTests row: it asserts multiple values under one key, a shape
// TestReadJSON's single-value want map doesn't express.
//
// GHSA-5gj4-9gm7-2fx2: a nested path and a literal property name containing a
// dot can flatten to the identical key -- {"account":{"role":"ATTACK"}} and
// {"account.role":"SAFE"} both produce "json.account.role". Overwriting the
// first value with the second would hide "ATTACK" from every rule that
// inspects ARGS_POST, while a standard JSON parser still exposes both
// properties to the backend. Both values must survive under the same key.
func TestReadJSONKeyCollisionPreservesBothValues(t *testing.T) {
	json := `{"account":{"role":"ATTACK"},"account.role":"SAFE"}`
	got, _, err := readJSON(json, maxRecursion, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ATTACK", "SAFE"}
	have := got["json.account.role"]
	if len(have) != len(want) {
		t.Fatalf("json.account.role = %v, want %v", have, want)
	}
	for i := range want {
		if have[i] != want[i] {
			t.Errorf("json.account.role[%d] = %q, want %q", i, have[i], want[i])
		}
	}
}

func TestReadJSON(t *testing.T) {
	for _, tc := range jsonTests {
		tt := tc
		t.Run(tt.name, func(t *testing.T) {
			jsonMap, _, err := readJSON(tt.json, maxRecursion, 0)

			if err != nil {
				if tt.err == nil || err.Error() != tt.err.Error() {
					t.Error(err)
				}
				return
			}

			for k, want := range tt.want {
				if have, ok := jsonMap[k]; ok {
					if len(have) != 1 || have[0] != want {
						t.Errorf("key=%s, want [%s], have %v", k, want, have)
					}
				} else {
					t.Errorf("missing key: %s", k)
				}
			}
			for k := range jsonMap {
				if _, ok := tt.want[k]; !ok {
					t.Errorf("unexpected key: %s", k)
				}
			}
		})
	}
}

// Helper function to get map keys
func mapKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func TestInvalidJSON(t *testing.T) {
	_, _, err := readJSON(`{invalid json`, maxRecursion, 0)
	if err == nil {
		// We expect an error for invalid JSON since we now validate
		t.Error("Expected error for invalid JSON, got nil")
	}
}

// Not a jsonTests row: maxRecursion is shared across all rows in that table,
// so a negative-limit case can't be expressed as one.
func TestReadJSONNegativeRecursionLimit(t *testing.T) {
	_, _, err := readJSON(`{"a": 1}`, -1, 0)
	want := "max recursion reached while reading json object"
	if err == nil || err.Error() != want {
		t.Errorf("want error %q, got %v", want, err)
	}
}

func BenchmarkReadJSON(b *testing.B) {
	for _, tc := range jsonTests {
		tt := tc
		b.Run(tt.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, _, err := readJSON(tt.json, maxRecursion, 0)
				if err != nil {
					b.Error(err)
				}
			}
		})
	}
}

// readJSONNoValidation is readJSON without the gjson.Valid pre-check.
// Used only in benchmarks to measure the overhead of validation.
func readJSONNoValidation(s string, maxRecursion int) (map[string][]string, error) {
	json := gjson.Parse(s)
	res := make(map[string][]string)
	key := []byte("json")
	_, err := readItems(json, key, maxRecursion, 0, 0, new(int), new(int), new(int), res)
	return res, err
}

// BenchmarkValidationOverhead measures the cost of pre-validating JSON with gjson.Valid
// in the context of the full readJSON pipeline (Valid + Parse + readItems).
// gjson.Parse is lazy (~9ns regardless of input size), so the real overhead is
// gjson.Valid vs the readItems traversal that does the actual parsing work.
func BenchmarkValidationOverhead(b *testing.B) {
	benchCases := []struct {
		name string
		json string
	}{
		{
			name: "small_object",
			json: `{"name":"John","age":30}`,
		},
		{
			name: "medium_object",
			json: `{"user":{"name":"John","email":"john@example.com","roles":["admin","user"]},"settings":{"theme":"dark","notifications":true},"metadata":{"created":"2026-01-01","updated":"2026-02-15"}}`,
		},
		{
			name: "large_array",
			json: func() string {
				var sb strings.Builder
				sb.WriteString("[")
				for i := range 100 {
					if i > 0 {
						sb.WriteString(",")
					}
					sb.WriteString(`{"id":` + strings.Repeat("1", 5) + `,"name":"user","active":true}`)
				}
				sb.WriteString("]")
				return sb.String()
			}(),
		},
		{
			name: "nested_10_levels",
			json: strings.Repeat(`{"a":`, 10) + "1" + strings.Repeat(`}`, 10),
		},
	}

	for _, bc := range benchCases {
		b.Run("WithValidation/"+bc.name, func(b *testing.B) {
			b.SetBytes(int64(len(bc.json)))
			for i := 0; i < b.N; i++ {
				if _, _, err := readJSON(bc.json, maxRecursion, 0); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("WithoutValidation/"+bc.name, func(b *testing.B) {
			b.SetBytes(int64(len(bc.json)))
			for i := 0; i < b.N; i++ {
				if _, err := readJSONNoValidation(bc.json, maxRecursion); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestReadJSONArgumentLimit is a regression test for GHSA-3ww9-vw83-9w5x:
// a small body decoding to a wide flat structure (e.g. a JSON array of
// scalars) must not grow the flattened map without bound, regardless of
// SecArgumentsLimit.
func TestReadJSONArgumentLimit(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("[")
	for i := range 10000 {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString("1")
	}
	sb.WriteString("]")

	res, truncated, err := readJSON(sb.String(), maxRecursion, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Error("expected truncated to be true")
	}
	// +1 for the "json" key holding the array length summary entry.
	if len(res) > 1001 {
		t.Errorf("expected at most ~1000 entries, got %d", len(res))
	}
}

func TestReadJSONArgumentLimitNested(t *testing.T) {
	// A nested structure that is wide at a deep level: the limit must stop
	// collection everywhere, not just at the top level.
	var sb strings.Builder
	sb.WriteString(`{"a":{"b":[`)
	for i := range 10000 {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString("1")
	}
	sb.WriteString(`]}}`)

	res, truncated, err := readJSON(sb.String(), maxRecursion, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Error("expected truncated to be true")
	}
	if len(res) > 1002 {
		t.Errorf("expected at most ~1000 entries, got %d", len(res))
	}
}

// TestReadJSONArgumentLimitCountsCollidedValues is a regression test for the
// merge of GHSA-5gj4-9gm7-2fx2 (values preserved on a key collision) with
// GHSA-3ww9-vw83-9w5x's argument limit: counting distinct keys (len(res))
// instead of total values would let repeated colliding keys pile up
// unboundedly many values under one key without ever tripping
// SecArgumentsLimit, since gjson.ForEach surfaces every literal duplicate
// key in the raw JSON text.
func TestReadJSONArgumentLimitCountsCollidedValues(t *testing.T) {
	const limit = 1000
	var sb strings.Builder
	sb.WriteString("{")
	for i := range 10000 {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`"a":1`)
	}
	sb.WriteString("}")

	res, truncated, err := readJSON(sb.String(), maxRecursion, limit)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Error("expected truncated to be true")
	}
	total := 0
	for _, values := range res {
		total += len(values)
	}
	if total > limit {
		t.Errorf("argument limit %d exceeded: got %d values across %d key(s)", limit, total, len(res))
	}
}

// TestJSONNestingExceedsLimit covers jsonNestingExceedsLimit directly: an
// iterative bracket-depth count with no recursion, added for
// GHSA-6gcq-wc29-5xf2 to bound input before gjson.Valid's recursive descent
// ever sees it.
func TestJSONNestingExceedsLimit(t *testing.T) {
	tests := []struct {
		name  string
		json  string
		limit int
		want  bool
	}{
		{name: "flat_object_within_limit", json: `{"a":1,"b":2}`, limit: 10, want: false},
		{name: "nesting_exactly_at_limit", json: strings.Repeat("[", 10) + "1" + strings.Repeat("]", 10), limit: 10, want: false},
		{name: "nesting_one_over_limit", json: strings.Repeat("[", 11) + "1" + strings.Repeat("]", 11), limit: 10, want: true},
		{name: "brackets_inside_string_value_not_counted", json: `{"a":"[[[[[[[[[[[["}`, limit: 10, want: false},
		{name: "escaped_quote_does_not_end_string_early", json: `{"a":"\"[[[[[[[[[[["}`, limit: 10, want: false},
		{name: "unterminated_deep_nesting_still_detected", json: strings.Repeat("[", 11), limit: 10, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := jsonNestingExceedsLimit(tt.json, tt.limit); got != tt.want {
				t.Errorf("jsonNestingExceedsLimit(%q, %d) = %v, want %v", tt.json, tt.limit, got, tt.want)
			}
		})
	}
}

func TestValidJSONPrefix(t *testing.T) {
	t.Run("every_prefix_of_valid_document", func(t *testing.T) {
		doc := " \t\r\n" + `{"s":"a\"b\\c\/d\b\f\n\r\t\u0041é🔥","nums":[0,-0,123,-45.67,1e5,1E-5,0.5e+2],"lits":[true,false,null],"empty":[{},[]]}` + "\r\n "
		for k := 1; k <= len(doc); k++ {
			if !validJSONPrefix(doc[:k]) {
				t.Errorf("validJSONPrefix failed at cut %d (%q)", k, doc[:k])
			}
		}
	})

	tests := []struct {
		name string
		json string
		want bool
	}{
		{name: "scalar_with_trailing_ws", json: "123 \t\r\n", want: true},
		{name: "deep_nesting_spills_stack", json: strings.Repeat("[", 100), want: true},
		{name: "empty", json: ``, want: false},
		{name: "trailing_after_object", json: `{"a":1} trailing`, want: false},
		{name: "trailing_after_scalar", json: `true false`, want: false},
		{name: "unquoted_key", json: `{"a":1, bad:"x"`, want: false},
		{name: "invalid_key_escape", json: `{"\q`, want: false},
		{name: "missing_colon", json: `{"a" 1`, want: false},
		{name: "missing_value", json: `{"a":}`, want: false},
		{name: "trailing_comma", json: `[1,]`, want: false},
		{name: "leading_comma", json: `{,`, want: false},
		{name: "mismatched_bracket", json: `{"a":1]`, want: false},
		{name: "invalid_escape", json: `{"a":"\q`, want: false},
		{name: "invalid_unicode_escape", json: `{"a":"\u12g`, want: false},
		{name: "unescaped_control_char", json: "{\"a\":\"line1\nline2", want: false},
		{name: "leading_zero", json: `{"a":01`, want: false},
		{name: "space_after_minus", json: `{"a":- `, want: false},
		{name: "dot_without_fraction", json: `{"a":1.e5`, want: false},
		{name: "double_exponent_sign", json: `{"a":1e++2`, want: false},
		{name: "invalid_literal", json: `{"a":trux`, want: false},
		{name: "non_rfc_whitespace", json: "\v{\"a\":1}", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := validJSONPrefix(tt.json); got != tt.want {
				t.Errorf("validJSONPrefix(%q) = %v, want %v", tt.json, got, tt.want)
			}
		})
	}
}

func TestReadJSONCutEscapedClosingQuote(t *testing.T) {
	tests := []struct {
		name  string
		json  string
		wantB []string
	}{
		{
			name:  "unfinished_escaped_quote",
			json:  `{"a":"ok","b":"x\"`,
			wantB: nil,
		},
		{
			name:  "unfinished_triple_backslash_quote",
			json:  `{"a":"ok","b":"x\\\"`,
			wantB: nil,
		},
		{
			name:  "closed_escaped_backslash",
			json:  `{"a":"ok","b":"x\\"`,
			wantB: []string{`x\`},
		},
		{
			name:  "closed_plain_string",
			json:  `{"a":"ok","b":"x"`,
			wantB: []string{"x"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _, err := readJSONCut(tt.json, maxRecursion, 0, true)
			if err != nil {
				t.Fatalf("readJSONCut(%q) unexpected error: %v", tt.json, err)
			}
			if have := got["json.a"]; len(have) != 1 || have[0] != "ok" {
				t.Errorf("json.a = %v, want [ok]", have)
			}
			haveB, ok := got["json.b"]
			if tt.wantB == nil {
				if ok {
					t.Errorf("unexpected json.b = %v", haveB)
				}
				return
			}
			if !ok || len(haveB) != len(tt.wantB) || haveB[0] != tt.wantB[0] {
				t.Errorf("json.b = %v (present=%v), want %v", haveB, ok, tt.wantB)
			}
		})
	}
}

// TestReadJSONArgumentLimitTruncationEnforcesRecursionLimit is a regression
// test for GHSA-6gcq-wc29-5xf2: when argumentLimit truncates the walk before
// it ever reaches a deeply nested tail, readItems's own recursion guard
// never fires for that tail (it is simply never visited). Before the fix,
// readJSON then fell through to an unconditional gjson.Valid(s) call, which
// recurses with no depth bound and -- on a sufficiently deep tail --
// crashes the process with an unrecoverable stack overflow instead of
// returning an error. Here the nesting is kept small enough to stay safe to
// run in the normal suite; the mechanism is identical regardless of depth.
func TestReadJSONArgumentLimitTruncationEnforcesRecursionLimit(t *testing.T) {
	const limit = 50
	depth := limit*2 + 20 // comfortably past the recursion limit

	var sb strings.Builder
	sb.WriteString("[")
	for range limit {
		sb.WriteString("1,")
	}
	// A single element that is itself nested past the limit, hidden right
	// after the scalars that exhaust argumentLimit: readItems's ForEach
	// stops before ever recursing into it.
	sb.WriteString(strings.Repeat("[", depth))
	sb.WriteString("1")
	sb.WriteString(strings.Repeat("]", depth))
	sb.WriteString("]")

	_, truncated, err := readJSON(sb.String(), limit, limit)
	if !truncated {
		t.Error("expected truncated to be true")
	}
	want := "max recursion reached while reading json object"
	if err == nil || err.Error() != want {
		t.Errorf("want error %q, got %v", want, err)
	}
}

func TestReadJSONNoArgumentLimit(t *testing.T) {
	res, truncated, err := readJSON(`{"a":1,"b":2,"c":3}`, maxRecursion, 0)
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("expected truncated to be false when argumentLimit is 0 (no limit)")
	}
	if len(res) != 3 {
		t.Errorf("expected 3 entries, got %d: %v", len(res), res)
	}
}

func BenchmarkReadJSONArgumentLimit(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("[")
	for i := range 100000 {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString("1")
	}
	sb.WriteString("]")
	json := sb.String()

	b.Run("limit=1000", func(b *testing.B) {
		b.SetBytes(int64(len(json)))
		for i := 0; i < b.N; i++ {
			if _, _, err := readJSON(json, maxRecursion, 1000); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("no_limit", func(b *testing.B) {
		b.SetBytes(int64(len(json)))
		for i := 0; i < b.N; i++ {
			if _, _, err := readJSON(json, maxRecursion, 0); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// TestReadJSONArrayLengthRespectsArgumentLimit covers the entry written after
// ForEach returns, outside the guards inside the callback. Every array level
// added one entry past SecArgumentsLimit and left truncated false, so 1024
// nested arrays in a 2 KB body produced 1025 arguments and the deny rule that
// depends on the flag never fired.
func TestReadJSONArrayLengthRespectsArgumentLimit(t *testing.T) {
	// Small enough to stay under the byte budget.
	const limit = 5

	exactArray := "[" + strings.Repeat("1,", limit-1) + "1]"

	var padded strings.Builder
	padded.WriteString("{")
	for i := range limit {
		padded.WriteString(`"p` + strconv.Itoa(i) + `":[{}],`)
	}
	padded.WriteString(`"items":[1,2,3]}`)

	tests := []struct {
		name          string
		body          string
		wantTruncated bool
		wantValues    int // total values in the result; 0 skips the check
	}{
		{
			// 1 value plus limit length entries.
			name:          "deeply nested arrays",
			body:          strings.Repeat("[", 20) + "1" + strings.Repeat("]", 20),
			wantTruncated: true,
			wantValues:    limit + 1,
		},
		{
			// The length entry does not count toward the limit.
			name:          "array of exactly the limit",
			body:          exactArray,
			wantTruncated: false,
			wantValues:    limit + 1,
		},
		{
			// The partial length is not written.
			name:          "array longer than the limit",
			body:          "[" + strings.Repeat("1,", limit) + "1]",
			wantTruncated: true,
			wantValues:    limit,
		},
		{
			// The padding fills the length cap, so the items length is
			// dropped and truncated is set.
			name:          "length entries padded by empty-object arrays",
			body:          padded.String(),
			wantTruncated: true,
			wantValues:    limit + 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, truncated, err := readJSON(tt.body, 10000, limit)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if truncated != tt.wantTruncated {
				t.Errorf("truncated = %v, want %v", truncated, tt.wantTruncated)
			}
			total := 0
			for _, values := range res {
				total += len(values)
			}
			if total > 2*limit {
				t.Errorf("got %d values, want at most %d (limit for real values plus limit for length entries)", total, 2*limit)
			}
			if tt.wantValues > 0 && total != tt.wantValues {
				t.Errorf("got %d values, want %d", total, tt.wantValues)
			}
		})
	}
}

// TestReadJSONBoundsFlattenedBytes covers memory growth that the argument
// count cannot see. Keys carry the full path and are rewritten per leaf, so a
// body of long paths stays under the argument limit while retaining many times
// its own size. Outgrowing the budget is an error, not a truncation.
func TestReadJSONBoundsFlattenedBytes(t *testing.T) {
	const limit = 1000

	var longPaths strings.Builder
	for i := range 8 {
		longPaths.WriteString(`{"` + strings.Repeat("p", 200) + strconv.Itoa(i) + `":`)
	}
	longPaths.WriteString("{")
	for i := range 999 {
		if i > 0 {
			longPaths.WriteString(",")
		}
		longPaths.WriteString(`"leaf` + strconv.Itoa(i) + `":"` + strings.Repeat("v", 20) + `"`)
	}
	longPaths.WriteString("}" + strings.Repeat("}", 8))

	tests := []struct {
		name string
		body string
	}{
		{
			name: "long paths rewritten per leaf",
			body: longPaths.String(),
		},
		{
			// GHSA-6r3q-mjv7-xr8m: the array-length entry written after each
			// ForEach checked argumentLimit but not byteBudget. Every nesting
			// level adds one argument but repeats the full ~20 KB path, so
			// this ~20 KB body retained ~4 MB with truncated=false.
			name: "long key under many single-element arrays",
			body: `{"` + strings.Repeat("a", 20000) + `":` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `}`,
		},
		{
			name: "body-sized key repeated per leaf",
			body: `{"` + strings.Repeat("a", 2<<20) + `":{"a0":1,"a1":1,"a2":1,"a3":1,"a4":1,"a5":1,"a6":1,"a7":1}}`,
		},
		{
			// A 1.2 KB body: eight times its size is under flattenBytesFloor,
			// so the floor is the bound, and 100 copies of the key outgrow it.
			name: "small body with a long key repeated per element",
			body: `{"` + strings.Repeat("a", 1000) + `":[` + strings.Repeat("0,", 99) + `0]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, truncated, err := readJSON(tt.body, 10000, limit)
			if err == nil || !strings.Contains(err.Error(), "flattened form exceeds") {
				t.Fatalf("expected the byte budget error, got %v", err)
			}
			stored := 0
			for k, values := range res {
				stored += len(k)
				for _, v := range values {
					stored += len(v)
				}
			}
			budget := max(len(tt.body)*flattenBytesFactor, flattenBytesFloor)
			if stored > budget {
				t.Errorf("flattened form retained %d bytes, over the %d byte budget for a %d byte body",
					stored, budget, len(tt.body))
			}
			if truncated {
				t.Error("truncated is reserved for the argument limit, the byte budget must not set it")
			}
			if len(res) == 0 {
				t.Error("expected the values flattened before the budget ran out to be kept for inspection")
			}
			if len(res) >= limit {
				t.Errorf("expected the byte budget to stop the walk before the argument limit, got %d arguments", len(res))
			}
		})
	}
}

// TestReadJSONLeavesOrdinaryPayloadsIntact guards the byte budget against
// truncating traffic it was never meant to touch.
func TestReadJSONLeavesOrdinaryPayloadsIntact(t *testing.T) {
	var users strings.Builder
	users.WriteString(`{"users":[`)
	for i := range 200 {
		if i > 0 {
			users.WriteString(",")
		}
		users.WriteString(`{"id":` + strconv.Itoa(i) + `,"name":"user` + strconv.Itoa(i) +
			`","email":"u` + strconv.Itoa(i) + `@example.com","active":true}`)
	}
	users.WriteString(`]}`)

	var ids strings.Builder
	ids.WriteString(`{"selected_product_ids":[`)
	for i := range 250 {
		if i > 0 {
			ids.WriteString(",")
		}
		ids.WriteString(strconv.Itoa(i + 1))
	}
	ids.WriteString(`]}`)

	tests := []struct {
		name string
		body string
		// want is the number of flattened arguments: every scalar, plus one
		// entry for the length of each list.
		want int
	}{
		{
			name: "list of objects",
			body: users.String(),
			want: 200*4 + 1,
		},
		{
			// Every element repeats the key, so this 918 byte body flattens
			// to more than eight times its size.
			name: "list of short numbers under one long key",
			body: ids.String(),
			want: 250 + 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, truncated, err := readJSON(tt.body, 10000, 1000)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if truncated {
				t.Errorf("a %d byte API-shaped payload must not be truncated, got %d arguments", len(tt.body), len(res))
			}
			if len(res) != tt.want {
				t.Errorf("expected all %d arguments, got %d", tt.want, len(res))
			}
		})
	}
}
