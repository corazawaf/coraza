// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"runtime"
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
