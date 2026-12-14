// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type xmlBodyProcessor struct {
}

func (*xmlBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	values, contents, err := readXMLDepth(reader, options.RequestBodyRecursionLimit)
	col := v.RequestXML()
	col.Set("//@*", values)
	col.Set("/*", contents)
	return err
}

func (*xmlBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	return nil
}

func readXML(reader io.Reader) ([]string, []string, error) {
	return readXMLDepth(reader, 0)
}

// readXMLDepth fails once more than maxDepth elements are open at once.
// A maxDepth of zero or less means no limit.
func readXMLDepth(reader io.Reader, maxDepth int) ([]string, []string, error) {
	depth := 0
	var attrs []string
	var content []string
	// Text directly inside each open element, given joined too when markup cut a word.
	type ownText struct {
		sb      strings.Builder
		pieces  int
		tight   bool // some cut has no whitespace on either side
		endsSp  bool
		hasPrev bool
	}
	var open []*ownText
	dec := xml.NewDecoder(reader)
	dec.Strict = false
	dec.AutoClose = xml.HTMLAutoClose
	dec.Entity = xml.HTMLEntity
	sawElement := false
	var subsetErr error
	for {
		token, err := dec.Token()
		// Before the root element a cut body is a prolog the decoder could not delimit.
		if err != nil && err != io.EOF && (!sawElement || !isUnexpectedEOFXMLSyntaxError(err)) {
			return nil, nil, err
		}
		if token == nil {
			break
		}
		switch tok := token.(type) {
		case xml.StartElement:
			sawElement = true
			open = append(open, &ownText{})
			depth++
			if maxDepth > 0 && depth > maxDepth {
				return nil, nil, errors.New("max recursion reached while reading xml object")
			}
			for _, attr := range tok.Attr {
				attrs = append(attrs, attr.Value)
			}
		case xml.EndElement:
			if n := len(open); n > 0 {
				if o := open[n-1]; o.pieces > 1 && o.tight {
					content = append(content, strings.TrimSpace(o.sb.String()))
				}
				open = open[:n-1]
			}
			depth--
		case xml.CharData:
			c := strings.TrimSpace(string(tok))
			if c != "" {
				content = append(content, c)
			}
			if n := len(open); n > 0 {
				o := open[n-1]
				if len(tok) > 0 {
					first, _ := utf8.DecodeRune(tok)
					last, _ := utf8.DecodeLastRune(tok)
					if o.hasPrev && !o.endsSp && !unicode.IsSpace(first) {
						o.tight = true
					}
					o.endsSp, o.hasPrev = unicode.IsSpace(last), true
				}
				o.sb.Write(tok)
				if c != "" {
					o.pieces++
				}
			}
		case xml.Directive:
			// The decoder cannot delimit an internal subset the way an XML parser does,
			// so the body cannot be inspected as the backend reads it.
			if subsetErr == nil && bytes.IndexByte(tok, '[') != -1 {
				subsetErr = errors.New("xml: DOCTYPE with an internal subset is not supported")
			}
		}
	}
	return attrs, content, subsetErr
}

func isUnexpectedEOFXMLSyntaxError(err error) bool {
	var serr *xml.SyntaxError
	return errors.As(err, &serr) && serr.Msg == "unexpected EOF"
}

var (
	_ plugintypes.BodyProcessor = &xmlBodyProcessor{}
)

func init() {
	RegisterBodyProcessor("xml", func() plugintypes.BodyProcessor {
		return &xmlBodyProcessor{}
	})
}
