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
	return processXML(reader, v, options.RequestBodyRecursionLimit, options.ArgumentLimit, cutByLimit, v.RequestXML())
}

func (*xmlBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	cutByLimit := false
	if ode := v.OutboundDataError(); ode != nil {
		cutByLimit = ode.Get() == "1"
	}
	return processXML(reader, v, options.ResponseBodyRecursionLimit, options.ArgumentLimit, cutByLimit, v.ResponseXML())
}

func processXML(reader io.Reader, v plugintypes.TransactionVariables, maxDepth, limit int, cutByLimit bool, col collection.Map) error {
	// Only a body cut by SecRequestBodyLimit/SecResponseBodyLimit under ProcessPartial
	// (INBOUND_DATA_ERROR=1 / OUTBOUND_DATA_ERROR=1) may end before the document does.
	values, contents, truncated, err := readXMLCut(reader, maxDepth, limit, cutByLimit)
	if err != nil && !errors.Is(err, errNotXMLDocument) {
		return err
	}
	// A body that is not an XML document keeps what was read, as invalid JSON does.
	col.Set("//@*", values)
	col.Set("/*", contents)
	if truncated {
		// The values past the limit were dropped, as arguments of the other body
		// processors are; the transaction turns this into REQBODY_ERROR too.
		if alr := v.ArgumentsLimitReached(); alr != nil {
			alr.(*collections.Single).Set("1")
		}
	}
	return err
}

// readXML returns the attribute values as encoding/xml reads them and, when a value holds
// tab, CR or LF, the values as XML 1.0 3.3.3 reads them (white space becomes one space).
func readXML(reader io.Reader) ([]string, []string, error) {
	attrs, content, _, err := readXMLCut(reader, 0, 0, true)
	return attrs, content, err
}

// readXMLCut fails once more than maxDepth elements are open at once (a maxDepth
// of zero or less means no limit). An early end of input is accepted only when
// cutByLimit is set, as the decoder drops the token it was reading at that point.
//
// It keeps at most limit values, attribute values and text values counted
// together (a limit of zero or less means no limit), and reports through
// truncated that the body holds more. The values are what every rule on the XML
// collection reads one by one, and the body size does not bound their number: a
// body of small elements under SecRequestBodyLimit holds millions of them. The
// rest of the body is not read once the limit is passed, so an error after that
// point is not reported.
func readXMLCut(reader io.Reader, maxDepth, limit int, cutByLimit bool) (attrs, content []string, truncated bool, err error) {
	var raw bytes.Buffer
	attrs, content, truncated, err = decodeXML(io.TeeReader(reader, &raw), maxDepth, limit, cutByLimit)
	if truncated {
		return attrs, content, true, err
	}
	if err == nil {
		err = checkXMLRefs(raw.Bytes(), cutByLimit)
	}
	if err != nil || !slices.ContainsFunc(attrs, func(v string) bool { return strings.ContainsAny(v, "\t\r\n") }) {
		return attrs, content, false, err
	}
	normalized, _, _, err := decodeXML(&normalizeSpaceReader{r: &raw}, maxDepth, 0, cutByLimit)
	if err != nil {
		return nil, nil, false, err
	}
	for i, v := range normalized {
		if i >= len(attrs) || v != attrs[i] {
			if limit > 0 && len(attrs)+len(content) >= limit {
				return attrs, content, true, nil
			}
			attrs = append(attrs, v)
		}
	}
	return attrs, content, false, nil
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

// startTagGuard hands the decoder its input one byte at a time and ends the
// input inside a start tag that holds more attributes than the caller can still
// keep. The decoder builds the whole attribute list of a tag before it returns
// the tag, so a limit applied to the returned list comes too late: one tag of
// millions of attributes is allocated in full first (12.5 MiB of " a" peaked
// above 1 GiB of heap).
//
// It follows the decoder's own reading of a start tag in non-strict mode
// (attributes without a value, values without quotes), and only inside a token
// that the decoder is about to read as a start tag, so text, comments, CDATA
// sections, processing instructions and directives are never counted.
type startTagGuard struct {
	r        io.Reader
	buf      [4096]byte
	pos, end int   // unread bytes are buf[pos:end]
	err      error // what r returned with the last bytes read
	read     int64 // bytes handed to the decoder
	last     byte  // the last of them
	state    int
	quote    byte
	attrs    int  // attributes begun in the current start tag
	room     int  // values the caller can still keep
	cut      bool // the input was ended inside a start tag
}

const (
	tagNone      = iota // not in a start tag
	tagFirst            // the next byte is the first of a token
	tagSecond           // after '<'
	tagName             // in the element name
	tagBetween          // where an attribute, '/' or '>' may follow
	tagAttrName         // in an attribute name
	tagAfterName        // after an attribute name: '=' or the next attribute
	tagAfterEq          // after '=': a quoted or an unquoted value
	tagQuoted           // in a quoted value
	tagUnquoted         // in an unquoted value
)

// begin tells the guard that the decoder reads a new token from offset, and how
// many values the caller can still keep. The decoder may already hold the first
// byte of the token: it reads one byte ahead to find the end of text.
func (g *startTagGuard) begin(offset int64, room int) {
	g.room, g.attrs = room, 0
	switch {
	case g.read == offset:
		g.state = tagFirst
	case g.read == offset+1 && g.last == '<':
		g.state = tagSecond
	default:
		g.state = tagNone
	}
}

func (g *startTagGuard) ReadByte() (byte, error) {
	if g.pos == g.end {
		if err := g.fill(); err != nil {
			return 0, err
		}
	}
	b := g.buf[g.pos]
	g.pos++
	if g.state != tagNone && g.overflows(b) {
		// b begins one attribute more than the caller needs to see that the
		// limit is passed. The decoder is between two attributes here, so '>'
		// in place of b closes the tag with the attributes read so far, and
		// the input ends there.
		g.cut = true
		g.pos, g.end, g.err = 0, 0, io.EOF
		b = '>'
	}
	g.read++
	g.last = b
	return b, nil
}

// fill reads the next bytes of the input into the empty buffer.
func (g *startTagGuard) fill() error {
	for range 100 {
		if g.err != nil {
			return g.err
		}
		g.pos = 0
		g.end, g.err = g.r.Read(g.buf[:])
		if g.end > 0 {
			return nil
		}
	}
	return io.ErrNoProgress
}

// Read is here for xml.NewDecoder, which takes an io.Reader and then reads
// through ReadByte.
func (g *startTagGuard) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b, err := g.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = b
	return 1, nil
}

// overflows follows b through the start tag and reports whether b begins an
// attribute past room+1, the first count that shows the caller the limit is passed.
func (g *startTagGuard) overflows(b byte) bool {
	for {
		switch g.state {
		case tagFirst:
			g.state = tagNone
			if b == '<' {
				g.state = tagSecond
			}
			return false
		case tagSecond:
			if b == '/' || b == '?' || b == '!' {
				g.state = tagNone
				return false
			}
			g.state = tagName
		case tagName:
			if isXMLNameByte(b) {
				return false
			}
			g.state = tagBetween
		case tagBetween:
			switch {
			case b == '>':
				g.state = tagNone
			case isXMLNameByte(b):
				if g.attrs > g.room {
					return true
				}
				g.attrs++
				g.state = tagAttrName
			}
			return false
		case tagAttrName:
			if isXMLNameByte(b) {
				return false
			}
			g.state = tagAfterName
		case tagAfterName:
			if isXMLSpace(b) {
				return false
			}
			if b == '=' {
				g.state = tagAfterEq
				return false
			}
			g.state = tagBetween
		case tagAfterEq:
			if isXMLSpace(b) {
				return false
			}
			if b == '"' || b == '\'' {
				g.quote = b
				g.state = tagQuoted
				return false
			}
			g.state = tagUnquoted
		case tagQuoted:
			if b == g.quote {
				g.state = tagBetween
			}
			return false
		case tagUnquoted:
			// The bytes the decoder takes into an unquoted value.
			if b != '.' && b < utf8.RuneSelf && isXMLNameByte(b) {
				return false
			}
			g.state = tagBetween
		default:
			return false
		}
	}
}

// isXMLNameByte reports whether the decoder takes b into a name.
func isXMLNameByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9') ||
		b == '_' || b == ':' || b == '.' || b == '-' || b >= utf8.RuneSelf
}

// isXMLSpace reports whether the decoder skips b as white space inside a tag.
func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func decodeXML(reader io.Reader, maxDepth, limit int, cutByLimit bool) ([]string, []string, bool, error) {
	depth := 0
	var attrs []string
	var content []string
	// room reports whether one more value can be kept, and records that the
	// body holds more values than limit when it cannot.
	truncated := false
	room := func() bool {
		if limit > 0 && len(attrs)+len(content) >= limit {
			truncated = true
		}
		return !truncated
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
	var guard *startTagGuard
	if limit > 0 {
		guard = &startTagGuard{r: reader}
		reader = guard
	}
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
			(len(content) == 0 || content[len(content)-1] != j) && room() {
			content = append(content, j)
		}
		text.Reset()
		tokens = 0
	}
	for {
		if truncated {
			return attrs, content, true, subsetErr
		}
		if guard != nil {
			guard.begin(dec.InputOffset(), limit-len(attrs)-len(content))
		}
		token, err := dec.Token()
		if token == nil && guard != nil && guard.cut {
			// The guard ended the input: whatever the decoder makes of that
			// end, the body holds more values than the limit.
			return attrs, content, true, subsetErr
		}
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
			sawRoot = true
			open = append(open, &ownText{})
			depth++
			if maxDepth > 0 && depth > maxDepth {
				return nil, nil, false, errors.New("max recursion reached while reading xml object")
			}
			for _, attr := range tok.Attr {
				if !room() {
					break
				}
				attrs = append(attrs, attr.Value)
			}
		case xml.EndElement:
			flushText()
			if n := len(open); n > 0 {
				if o := open[n-1]; o.pieces > 1 && o.tight {
					if s := strings.TrimSpace(o.sb.String()); content[len(content)-1] != s && room() {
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
				if room() {
					content = append(content, c)
				}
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
	if truncated || subsetErr != nil {
		return attrs, content, truncated, subsetErr
	}
	if !sawRoot || textOutside {
		return attrs, content, false, errNotXMLDocument
	}
	return attrs, content, false, nil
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
