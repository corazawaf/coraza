// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"io"
	"runtime"
	"slices"
	gostrings "strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	corazaStrings "github.com/corazawaf/coraza/v3/internal/strings"
	"github.com/corazawaf/coraza/v3/internal/variables"
)

type testTransactionVariables struct {
	plugintypes.TransactionVariables
	requestXML            *collections.Map
	responseXML           *collections.Map
	argumentsLimitReached *collections.Single
	inboundDataError      *collections.Single
	outboundDataError     *collections.Single
}

func (tv *testTransactionVariables) RequestXML() collection.Map {
	return tv.requestXML
}

func (tv *testTransactionVariables) ResponseXML() collection.Map {
	return tv.responseXML
}

func (tv *testTransactionVariables) ArgumentsLimitReached() collection.Single {
	return tv.argumentsLimitReached
}

func (tv *testTransactionVariables) InboundDataError() collection.Single {
	return tv.inboundDataError
}

func (tv *testTransactionVariables) OutboundDataError() collection.Single {
	return tv.outboundDataError
}

func newTestTransactionVariables() *testTransactionVariables {
	return &testTransactionVariables{
		requestXML:            collections.NewMap(variables.RequestXML),
		responseXML:           collections.NewMap(variables.ResponseXML),
		argumentsLimitReached: collections.NewSingle(variables.ArgumentsLimitReached),
		inboundDataError:      collections.NewSingle(variables.InboundDataError),
		outboundDataError:     collections.NewSingle(variables.OutboundDataError),
	}
}

func TestXMLAttribures(t *testing.T) {
	xmldoc := `<?xml version="1.0" encoding="UTF-8"?>
<bookstore>
<book>
  <title lang="en">Harry <bold>Potter</bold> Biography</title>
  <price secret="value">29.99</price>
</book>

<book>
  <title lang="en">Learning XML</title>
  <price>39.95</price>
</book>

</bookstore>`
	attrs, contents, err := readXML(bytes.NewReader([]byte(xmldoc)))
	if err != nil {
		t.Error(err)
	}
	if len(attrs) != 3 {
		t.Errorf("Expected 3 attributes, got %d", len(attrs))
	}
	if len(contents) != 6 {
		t.Errorf("Expected 6 contents, got %d", len(contents))
	}
	eattrs := []string{"en", "value"}
	econtent := []string{"Harry", "Potter", "Biography", "29.99", "Learning XML", "39.95"}
	for _, attr := range eattrs {
		if !corazaStrings.InSlice(attr, attrs) {
			t.Errorf("Expected attribute %s, got %v", attr, attrs)
		}
	}
	for _, content := range econtent {
		if !corazaStrings.InSlice(content, contents) {
			t.Errorf("Expected content %s, got %v", content, contents)
		}
	}
}

func TestXMLPayloadFlexibility(t *testing.T) {
	xmldoc := `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading>
			<body>Don't forget me this weekend!
		</note>`
	_, contents, err := readXML(bytes.NewReader([]byte(xmldoc)))
	if err != nil {
		t.Error(err)
	}
	for _, content := range []string{"Tove", "Jani", "Reminder", "Don't forget me this weekend!"} {
		if !corazaStrings.InSlice(content, contents) {
			t.Errorf("Expected content %s, got %v", content, contents)
		}
	}
	if len(contents) != 4 {
		t.Errorf("Expected 4 contents, got %d", len(contents))
	}
}

func TestXMLUnexpectedEOF(t *testing.T) {
	testCases := []struct {
		Name  string
		Input string
		Want  []string
	}{
		{
			Name: "inTheMiddleOfText",
			Input: `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading>
			<body>Don't forget`,
			Want: []string{"Tove", "Jani", "Reminder", "Don't forget"},
		},
		{
			Name: "inTheMiddleOfStartElement",
			Input: `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading>
			<bod`,
			Want: []string{"Tove", "Jani", "Reminder"},
		},
		{
			Name: "inTheMiddleOfEndElement",
			Input: `<note>
			<to>Tove</to>
			<from>Jani</from>
			<heading>Reminder</heading`,
			Want: []string{"Tove", "Jani", "Reminder"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			xmldoc := tc.Input
			_, contents, err := readXML(bytes.NewReader([]byte(xmldoc)))
			if err != nil {
				t.Error(err)
			}
			if got, want := len(contents), len(tc.Want); got != want {
				t.Errorf("contents count mismatch, got=%d, want=%d", got, want)
			}
			for i := range min(len(contents), len(tc.Want)) {
				if got, want := contents[i], tc.Want[i]; got != want {
					t.Errorf("Expected content got=%s, want=%s", got, want)
				}
			}
		})
	}
}

// Not a profile: the claim is about memory growth, which no profile assertion sees.
// Text cut into many pieces must cost memory linear in its size: doubling the
// pieces must not quadruple the bytes allocated.
func TestXMLManyTextPiecesAllocLinear(t *testing.T) {
	allocated := func(n int) uint64 {
		body := "<a>" + gostrings.Repeat("x<!---->", n) + "</a>"
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, _, err := readXML(gostrings.NewReader(body)); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(4000), allocated(8000)
	if large > 3*small {
		t.Errorf("bytes allocated grow faster than the input: %d for 4000 pieces, %d for 8000", small, large)
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// Not a profile: the rows compare the kept values in order and the bytes read
// from the body, which no profile assertion sees.
func TestXMLValueLimit(t *testing.T) {
	tests := []struct {
		name          string
		body          string
		limit         int
		wantAttrs     []string
		wantContent   []string
		wantTruncated bool
		// maxRead, when set, is the most bytes of the body that may be read.
		maxRead int
	}{
		{
			name:          "text values over the limit are dropped",
			body:          `<r><a>1</a><a>2</a><a>3</a><a>4</a></r>`,
			limit:         3,
			wantContent:   []string{"1", "2", "3"},
			wantTruncated: true,
		},
		{
			name:        "a body with exactly the limit is kept whole",
			body:        `<r><a>1</a><a>2</a><a>3</a></r>`,
			limit:       3,
			wantContent: []string{"1", "2", "3"},
		},
		{
			name:          "attribute values and text values share one count",
			body:          `<r a="1"><b c="2">3</b><d>4</d></r>`,
			limit:         3,
			wantAttrs:     []string{"1", "2"},
			wantContent:   []string{"3"},
			wantTruncated: true,
		},
		{
			name:        "a limit of zero keeps every value",
			body:        `<r a="1"><b c="2">3</b><d>4</d></r>`,
			limit:       0,
			wantAttrs:   []string{"1", "2"},
			wantContent: []string{"3", "4"},
		},
		{
			name:          "the joined form of a text cut by a comment counts as a value",
			body:          `<r>a<!---->b</r>`,
			limit:         2,
			wantContent:   []string{"a", "b"},
			wantTruncated: true,
		},
		{
			name:          "the normalized form of an attribute value counts as a value",
			body:          "<r a=\"x\ty\"/>",
			limit:         1,
			wantAttrs:     []string{"x\ty"},
			wantTruncated: true,
		},
		{
			name:          "one tag with more attributes than the limit",
			body:          `<r a b="2" c=3 d='4' e/>`,
			limit:         3,
			wantAttrs:     []string{"a", "2", "3"},
			wantTruncated: true,
		},
		{
			name:      "one tag with exactly the limit",
			body:      `<r a b="2" c=3/>`,
			limit:     3,
			wantAttrs: []string{"a", "2", "3"},
		},
		{
			name:      "names, spaces and '>' inside a quoted value are not attributes",
			body:      `<r a="b c > d=e f" g = 'h "i" j'/>`,
			limit:     2,
			wantAttrs: []string{"b c > d=e f", `h "i" j`},
		},
		{
			name:        "a tag written inside a comment or a CDATA section is not counted",
			body:        `<r><!-- <x a b c d e f> --><![CDATA[<x a b c d e f>]]></r>`,
			limit:       2,
			wantContent: []string{"<x a b c d e f>"},
		},
		{
			name:          "a tag of many attributes is not read to its end",
			body:          "<r" + gostrings.Repeat(" a", 200000) + "/>",
			limit:         3,
			wantAttrs:     []string{"a", "a", "a"},
			wantTruncated: true,
			maxRead:       8192,
		},
		{
			name:          "a body of many small elements is not read to its end",
			body:          "<r>" + gostrings.Repeat("<a>1</a>", 50000) + "</r>",
			limit:         3,
			wantContent:   []string{"1", "1", "1"},
			wantTruncated: true,
			maxRead:       8192,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &countingReader{r: gostrings.NewReader(tt.body)}
			attrs, content, truncated, err := readXMLCut(body, 0, tt.limit, false)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(attrs, tt.wantAttrs) {
				t.Errorf("attribute values: got %q, want %q", attrs, tt.wantAttrs)
			}
			if !slices.Equal(content, tt.wantContent) {
				t.Errorf("text values: got %q, want %q", content, tt.wantContent)
			}
			if truncated != tt.wantTruncated {
				t.Errorf("truncated: got %v, want %v", truncated, tt.wantTruncated)
			}
			if tt.maxRead > 0 && body.n > tt.maxRead {
				t.Errorf("read %d bytes of %d, want at most %d", body.n, len(tt.body), tt.maxRead)
			}
		})
	}
}

func TestXMLProcessAndArgumentLimit(t *testing.T) {
	bp := &xmlBodyProcessor{}
	xmldoc := `<response status="ok" code="200" extra="val"><data>SecretPayload</data><more>Text</more></response>`

	testCases := []struct {
		name string
		call func(body string, v *testTransactionVariables, opts plugintypes.BodyProcessorOptions) error
		col  func(v *testTransactionVariables) *collections.Map
	}{
		{
			name: "ProcessRequest",
			call: func(body string, v *testTransactionVariables, opts plugintypes.BodyProcessorOptions) error {
				return bp.ProcessRequest(gostrings.NewReader(body), v, opts)
			},
			col: func(v *testTransactionVariables) *collections.Map { return v.requestXML },
		},
		{
			name: "ProcessResponse",
			call: func(body string, v *testTransactionVariables, opts plugintypes.BodyProcessorOptions) error {
				return bp.ProcessResponse(gostrings.NewReader(body), v, opts)
			},
			col: func(v *testTransactionVariables) *collections.Map { return v.responseXML },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Without limit
			v := newTestTransactionVariables()
			if err := tc.call(xmldoc, v, plugintypes.BodyProcessorOptions{}); err != nil {
				t.Fatal(err)
			}
			if v.ArgumentsLimitReached().Get() == "1" {
				t.Error("expected ArgumentsLimitReached not to be set")
			}
			if got := len(tc.col(v).Get("//@*")); got != 3 {
				t.Errorf("expected 3 attributes, got %d", got)
			}
			if got := len(tc.col(v).Get("/*")); got != 2 {
				t.Errorf("expected 2 contents, got %d", got)
			}

			// With ArgumentLimit = 2 (truncates inside attributes)
			vAttrLimited := newTestTransactionVariables()
			if err := tc.call(xmldoc, vAttrLimited, plugintypes.BodyProcessorOptions{ArgumentLimit: 2}); err != nil {
				t.Fatal(err)
			}
			if vAttrLimited.ArgumentsLimitReached().Get() != "1" {
				t.Error("expected ArgumentsLimitReached to be set to 1")
			}
			total := len(tc.col(vAttrLimited).Get("//@*")) + len(tc.col(vAttrLimited).Get("/*"))
			if total != 2 {
				t.Errorf("expected 2 total XML items with limit=2, got %d", total)
			}

			// With ArgumentLimit = 4 (3 attrs + 1 content; truncates inside CharData)
			vContentLimited := newTestTransactionVariables()
			if err := tc.call(xmldoc, vContentLimited, plugintypes.BodyProcessorOptions{ArgumentLimit: 4}); err != nil {
				t.Fatal(err)
			}
			if vContentLimited.ArgumentsLimitReached().Get() != "1" {
				t.Error("expected ArgumentsLimitReached to be set to 1 on CharData truncation")
			}
			totalContentLimited := len(tc.col(vContentLimited).Get("//@*")) + len(tc.col(vContentLimited).Get("/*"))
			if totalContentLimited != 4 {
				t.Errorf("expected 4 total XML items with limit=4, got %d", totalContentLimited)
			}

			// Malformed XML returns an error
			vErr := newTestTransactionVariables()
			if err := tc.call(`<root></mismatch>`, vErr, plugintypes.BodyProcessorOptions{}); err == nil {
				t.Error("expected syntax error for mismatched XML closing tag")
			}
		})
	}
}
