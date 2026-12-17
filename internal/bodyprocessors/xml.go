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

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
)

type xmlBodyProcessor struct {
}

var errNotXMLDocument = errors.New("body is not an XML document")

func (*xmlBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	cutByLimit := false
	if ide := v.InboundDataError(); ide != nil {
		cutByLimit = ide.Get() == "1"
	}
	return processXML(reader, v, options, options.RequestBodyRecursionLimit, cutByLimit, v.RequestXML())
}

func (*xmlBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	cutByLimit := false
	if ode := v.OutboundDataError(); ode != nil {
		cutByLimit = ode.Get() == "1"
	}
	return processXML(reader, v, options, options.ResponseBodyRecursionLimit, cutByLimit, v.ResponseXML())
}

func processXML(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions, maxDepth int, cutByLimit bool, col collection.Map) error {
	// Only a body cut at the body limit under ProcessPartial may end before the document does.
	values, contents, truncated, err := readXMLCutLimit(reader, maxDepth, cutByLimit, options.ArgumentLimit)
	if err != nil && !errors.Is(err, errNotXMLDocument) {
		return err
	}
	// A body that is not an XML document keeps what was read, as invalid JSON does.
	col.Set("//@*", values)
	col.Set("/*", contents)
	if truncated {
		if alr := v.ArgumentsLimitReached(); alr != nil {
			alr.(*collections.Single).Set("1")
		}
	}
	return err
}

// readXML returns the attribute values as encoding/xml reads them and, when a value holds
// tab, CR or LF, the values as XML 1.0 3.3.3 reads them (white space becomes one space).
func readXML(reader io.Reader) ([]string, []string, error) {
	attrs, content, _, err := readXMLCutLimit(reader, 0, true, 0)
	return attrs, content, err
}

// readXMLCutLimit fails once more than maxDepth elements are open at once (a maxDepth
// of zero or less means no limit), and stops collecting items once limit is reached.
// An early end of input is accepted only when cutByLimit is set, as the decoder drops
// the token it was reading at that point.
func readXMLCutLimit(reader io.Reader, maxDepth int, cutByLimit bool, limit int) ([]string, []string, bool, error) {
	var raw bytes.Buffer
	attrs, content, truncated, err := decodeXML(io.TeeReader(reader, &raw), maxDepth, cutByLimit, limit)
	if err == nil {
		err = checkXMLRefs(raw.Bytes(), cutByLimit || truncated)
	}
	if err != nil || !slices.ContainsFunc(attrs, func(v string) bool { return strings.ContainsAny(v, "\t\r\n") }) {
		return attrs, content, truncated, err
	}
	normalized, _, _, err := decodeXML(&normalizeSpaceReader{r: &raw}, maxDepth, cutByLimit, limit)
	if err != nil {
		return nil, nil, false, err
	}
	for i, v := range normalized {
		if i >= len(attrs) || v != attrs[i] {
			if limit > 0 && len(attrs)+len(content) >= limit {
				truncated = true
				break
			}
			attrs = append(attrs, v)
		}
	}
	return attrs, content, truncated, nil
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

func decodeXML(reader io.Reader, maxDepth int, cutByLimit bool, limit int) ([]string, []string, bool, error) {
	depth := 0
	var attrs []string
	var content []string
	truncated := false
	atLimit := func() bool {
		return limit > 0 && len(attrs)+len(content) >= limit
	}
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
			if atLimit() {
				truncated = true
			} else {
				content = append(content, j)
			}
		}
		text.Reset()
		tokens = 0
	}
	for {
		token, err := dec.Token()
		if err != nil && err != io.EOF && (!cutByLimit || !isUnexpectedEOFXMLSyntaxError(err)) {
			return nil, nil, false, err
		}
		if token == nil {
			break
		}
		switch tok := token.(type) {
		case xml.ProcInst:
			if tok.Target == "xml" {
				if err := checkXMLDecl(string(tok.Inst)); err != nil {
					return nil, nil, false, err
				}
			}
		case xml.StartElement:
			flushText()
			if truncated {
				break
			}
			sawRoot = true
			open = append(open, &ownText{})
			depth++
			if maxDepth > 0 && depth > maxDepth {
				return nil, nil, false, errors.New("max recursion reached while reading xml object")
			}
			for _, attr := range tok.Attr {
				if atLimit() {
					truncated = true
					break
				}
				attrs = append(attrs, attr.Value)
			}
		case xml.EndElement:
			flushText()
			if truncated {
				break
			}
			if n := len(open); n > 0 {
				if o := open[n-1]; o.pieces > 1 && o.tight {
					if s := strings.TrimSpace(o.sb.String()); len(content) == 0 || content[len(content)-1] != s {
						if atLimit() {
							truncated = true
						} else {
							content = append(content, s)
						}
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
				if atLimit() {
					truncated = true
					break
				}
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
		if truncated {
			break
		}
	}
	flushText()
	if subsetErr != nil {
		return attrs, content, truncated, subsetErr
	}
	if !sawRoot || textOutside {
		return attrs, content, truncated, errNotXMLDocument
	}
	return attrs, content, truncated, nil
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

// checkXMLRefs refuses an entity reference that XML 1.0 does not declare
// (WFC: Entity Declared). Without an internal subset, which is refused already,
// only lt, gt, amp, apos, quot and character references are declared. The decoder
// keeps an undeclared reference as text and replaces HTML names, so it does not
// read such a body as an XML parser does. Comments, CDATA sections, processing
// instructions and declarations, where '&' is plain text, are skipped. A reference
// left open at the end is accepted only when cut is set.
func checkXMLRefs(b []byte, cut bool) error {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '<':
			var end string
			switch rest := b[i:]; {
			case bytes.HasPrefix(rest, []byte("<!--")):
				end = "-->"
			case bytes.HasPrefix(rest, []byte("<![CDATA[")):
				end = "]]>"
			case bytes.HasPrefix(rest, []byte("<?")):
				end = "?>"
			case bytes.HasPrefix(rest, []byte("<!")):
				end = ">"
			default:
				continue
			}
			j := bytes.Index(b[i+1:], []byte(end))
			if j == -1 {
				return nil
			}
			i += j + len(end)
		case '&':
			j := bytes.IndexByte(b[i:], ';')
			if j == -1 {
				if cut {
					return nil
				}
				return errors.New("xml: unterminated entity reference")
			}
			if !declaredXMLRef(string(b[i+1 : i+j])) {
				return errors.New("xml: undeclared entity reference")
			}
			i += j
		}
	}
	return nil
}

func declaredXMLRef(name string) bool {
	switch name {
	case "lt", "gt", "amp", "apos", "quot":
		return true
	}
	digits, ok := strings.CutPrefix(name, "#x")
	isDigit := func(r rune) bool { return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') }
	if !ok {
		if digits, ok = strings.CutPrefix(name, "#"); !ok {
			return false
		}
		isDigit = func(r rune) bool { return r >= '0' && r <= '9' }
	}
	return digits != "" && strings.IndexFunc(digits, func(r rune) bool { return !isDigit(r) }) == -1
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
