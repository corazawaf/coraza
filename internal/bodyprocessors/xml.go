// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type xmlBodyProcessor struct {
}

var errNotXMLDocument = errors.New("body is not an XML document")

func (*xmlBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	// Only a body cut by SecRequestBodyLimit under ProcessPartial
	// (INBOUND_DATA_ERROR=1) may end before the document does.
	values, contents, err := readXMLCut(reader, options.RequestBodyRecursionLimit, v.InboundDataError().Get() == "1")
	if err != nil && !errors.Is(err, errNotXMLDocument) {
		return err
	}
	// A body that is not an XML document keeps what was read, as invalid JSON does.
	col := v.RequestXML()
	col.Set("//@*", values)
	col.Set("/*", contents)
	return err
}

func (*xmlBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	return nil
}

// readXML returns the attribute values as encoding/xml reads them and, when a value holds
// tab, CR or LF, the values as XML 1.0 3.3.3 reads them (white space becomes one space).
func readXML(reader io.Reader) ([]string, []string, error) {
	return readXMLCut(reader, 0, true)
}

// readXMLCut fails once more than maxDepth elements are open at once (a maxDepth
// of zero or less means no limit). An early end of input is accepted only when
// cutByLimit is set, as the decoder drops the token it was reading at that point.
func readXMLCut(reader io.Reader, maxDepth int, cutByLimit bool) ([]string, []string, error) {
	var raw bytes.Buffer
	attrs, content, err := decodeXML(io.TeeReader(reader, &raw), maxDepth, cutByLimit)
	if err != nil || !slices.ContainsFunc(attrs, func(v string) bool { return strings.ContainsAny(v, "\t\r\n") }) {
		return attrs, content, err
	}
	normalized, _, err := decodeXML(&normalizeSpaceReader{r: &raw}, maxDepth, cutByLimit)
	if err != nil {
		return nil, nil, err
	}
	for i, v := range normalized {
		if i >= len(attrs) || v != attrs[i] {
			attrs = append(attrs, v)
		}
	}
	return attrs, content, nil
}

// normalizeSpaceReader turns each tab, CR, LF and CRLF into one space.
type normalizeSpaceReader struct {
	r      io.Reader
	lastCR bool
}

func (n *normalizeSpaceReader) Read(p []byte) (int, error) {
	for {
		c, err := n.r.Read(p)
		w := 0
		for _, b := range p[:c] {
			skip := b == '\n' && n.lastCR
			n.lastCR = b == '\r'
			if skip {
				continue
			}
			if b == '\t' || b == '\r' || b == '\n' {
				b = ' '
			}
			p[w] = b
			w++
		}
		if w > 0 || err != nil || c == 0 {
			return w, err
		}
	}
}

func decodeXML(reader io.Reader, maxDepth int, cutByLimit bool) ([]string, []string, error) {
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
	var subsetErr error
	// Token does not check the document shape: track the root and text outside it.
	var sawRoot, textOutside bool
	// text and tokens hold the text node being read; the decoder splits it at
	// CDATA sections, comments and processing instructions.
	var text strings.Builder
	var tokens int
	flushText := func() {
		// A node cut by comments, CDATA or processing instructions is also stored
		// joined, and TrimSpace drops a leading line break that can be a command
		// separator, so such a node is also stored as the application receives it.
		j := strings.TrimRightFunc(text.String(), unicode.IsSpace)
		lead := j[:len(j)-len(strings.TrimLeftFunc(j, unicode.IsSpace))]
		if j != "" && strings.TrimSpace(j) != "" &&
			(tokens > 1 || strings.ContainsAny(lead, "\r\n")) &&
			(len(content) == 0 || content[len(content)-1] != j) {
			content = append(content, j)
		}
		text.Reset()
		tokens = 0
	}
	for {
		token, err := dec.Token()
		if err != nil && err != io.EOF && (!cutByLimit || !isUnexpectedEOFXMLSyntaxError(err)) {
			return nil, nil, err
		}
		if token == nil {
			break
		}
		switch tok := token.(type) {
		case xml.ProcInst:
			if tok.Target == "xml" {
				if err := checkXMLDecl(string(tok.Inst)); err != nil {
					return nil, nil, err
				}
			}
		case xml.StartElement:
			flushText()
			sawRoot = true
			open = append(open, &ownText{})
			depth++
			if maxDepth > 0 && depth > maxDepth {
				return nil, nil, errors.New("max recursion reached while reading xml object")
			}
			for _, attr := range tok.Attr {
				attrs = append(attrs, attr.Value)
			}
		case xml.EndElement:
			flushText()
			if n := len(open); n > 0 {
				if o := open[n-1]; o.pieces > 1 && o.tight {
					if s := strings.TrimSpace(o.sb.String()); content[len(content)-1] != s {
						content = append(content, s)
					}
				}
				open = open[:n-1]
			}
			depth--
		case xml.CharData:
			text.Write(tok)
			tokens++
			c := strings.TrimSpace(string(tok))
			if c != "" {
				content = append(content, c)
				if depth <= 0 && c != "\ufeff" {
					textOutside = true
				}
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
	flushText()
	if subsetErr != nil {
		return attrs, content, subsetErr
	}
	if !sawRoot || textOutside {
		return attrs, content, errNotXMLDocument
	}
	return attrs, content, nil
}

// checkXMLDecl refuses a declaration naming an encoding other than UTF-8,
// allowing blanks around "=" which the decoder's own check does not.
func checkXMLDecl(decl string) error {
	const blanks = " \t\r\n"
	for {
		decl = strings.TrimLeft(decl, blanks)
		if decl == "" {
			return nil
		}
		name, rest, ok := strings.Cut(decl, "=")
		if !ok {
			return errors.New("xml: malformed XML declaration")
		}
		name = strings.TrimRight(name, blanks)
		rest = strings.TrimLeft(rest, blanks)
		if strings.ContainsAny(name, blanks) || rest == "" || (rest[0] != '"' && rest[0] != '\'') {
			return errors.New("xml: malformed XML declaration")
		}
		value, after, ok := strings.Cut(rest[1:], rest[:1])
		if !ok {
			return errors.New("xml: malformed XML declaration")
		}
		if name == "encoding" && !strings.EqualFold(value, "utf-8") {
			return fmt.Errorf("xml: unsupported XML encoding %q, only UTF-8 is supported", value)
		}
		decl = after
	}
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
