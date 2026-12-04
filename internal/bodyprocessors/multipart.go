// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"os"
	"strings"
	"unicode"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/internal/environment"
)

type multipartBodyProcessor struct{}

func (mbp *multipartBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	mimeType := options.Mime
	storagePath := options.StoragePath
	mediaType, params, err := mime.ParseMediaType(mimeType)
	if err != nil {
		v.MultipartStrictError().(*collections.Single).Set("1")
		return err
	}
	if !strings.HasPrefix(mediaType, "multipart/") {
		return errors.New("not a multipart body")
	}
	if hasBackslashBeforeClosingQuote(mimeType) {
		v.MultipartInvalidQuoting().(*collections.Single).Set("1")
		v.MultipartStrictError().(*collections.Single).Set("1")
	}
	if unquotedBoundaryNeedsQuoting(mimeType) {
		v.MultipartInvalidQuoting().(*collections.Single).Set("1")
		v.MultipartStrictError().(*collections.Single).Set("1")
	}
	// A backend that finds the boundary by substring may frame the body
	// differently; flag it, but keep parsing with the RFC value.
	if substringBoundary(mimeType) != params["boundary"] {
		v.MultipartStrictError().(*collections.Single).Set("1")
	}
	boundary := params["boundary"]
	closing := &closingDelimiterWatcher{r: reader, delimiter: []byte("--" + boundary + "--")}
	counter := &boundaryCounter{r: closing, marker: []byte("--" + boundary)}
	lines := newPartHeaderLineChecker(counter, boundary)
	endings := newLineEndings(lines, boundary)
	foldScanner := newHeaderFoldingScanner(endings, boundary)
	// A folded part header is read differently by other parsers: flag it.
	defer func() {
		if foldScanner.folded {
			v.MultipartStrictError().(*collections.Single).Set("1")
		}
	}()
	delimScanner := newDelimiterScanner(foldScanner, boundary)
	// Delimiter lines that other parsers read differently are flagged.
	defer func() {
		_, _ = io.Copy(io.Discard, delimScanner)
		delimScanner.finish()
		if delimScanner.flagged {
			v.MultipartStrictError().(*collections.Single).Set("1")
		}
	}()
	mr := multipart.NewReader(delimScanner, boundary)
	parts := 0
	totalSize := int64(0)
	fileCount := 0
	filesCol := v.Files()
	filesTmpNamesCol := v.FilesTmpNames()
	fileSizesCol := v.FilesSizes()
	postCol := v.ArgsPost()
	filesCombinedSizeCol := v.FilesCombinedSize()
	filesNamesCol := v.FilesNames()
	headersNames := v.MultipartPartHeaders()
	multipartFilenameCol := v.MultipartFilename()
	multipartFilenameCharsetCol := v.MultipartFilenameCharset()
	multipartFilenameLanguageCol := v.MultipartFilenameLanguage()
	multipartNameCol := v.MultipartName()
	argsStored := 0
	// addCountedField stores a field while fewer than SecArgumentsLimit are
	// stored. Past the limit the field is dropped and the flag is set.
	addCountedField := func(name, value string, quotedPrintable bool) {
		if options.ArgumentLimit > 0 && argsStored >= options.ArgumentLimit {
			v.ArgumentsLimitReached().(*collections.Single).Set("1")
			return
		}
		addField(postCol, name, value, quotedPrintable)
		argsStored++
	}
	tempWriter := bufio.NewWriterSize(nil, 4096)
	for {
		// NextRawPart keeps the transfer-encoding header and the bytes as sent.
		p, err := mr.NextRawPart()
		// Lines read so far include every header line of the part just returned.
		if lines.tooLong {
			v.MultipartStrictError().(*collections.Single).Set("1")
		}
		if err == io.EOF {
			// Drain the epilogue through the full reader chain (not just
			// counter directly): every wrapping scanner needs to see those
			// bytes too, to track its own framing past the closing delimiter.
			_, _ = io.Copy(io.Discard, delimScanner)
			// A complete body holds one "--boundary" per part plus the closing
			// one. More means text a backend may read as a delimiter.
			if boundary != "" && counter.count > parts+1 {
				v.MultipartStrictError().(*collections.Single).Set("1")
			}
			// NextRawPart returns a bare io.EOF both at the closing delimiter and when the
			// body ends inside the next part's header block; only the first is complete.
			if !closing.seen() {
				flagUnexpectedEOF(v)
			}
			break
		}
		// A body cut by SecRequestBodyLimit under ProcessPartial can also end
		// inside a boundary line, where NextPart wraps io.EOF: that is the end
		// of what was buffered, not a malformed body (see flagUnexpectedEOF).
		// Other errors, like a malformed part header, are flagged even then:
		// parsing stops there, so the rest of the body would go uninspected.
		if errors.Is(err, io.EOF) && v.InboundDataError().Get() == "1" {
			break
		}
		if err != nil {
			v.MultipartStrictError().(*collections.Single).Set("1")
			return err
		}
		parts++
		partName := p.FormName()
		duplicateHeader := false
		invalidHeaderName := false
		nestedMultipart := false
		for key, values := range p.Header {
			if len(values) > 1 {
				duplicateHeader = true
			}
			// net/textproto accepts a space in a header name; other parsers
			// read such a line as part of the value, so the body is invalid.
			if strings.Contains(key, " ") {
				invalidHeaderName = true
			}
			for _, value := range values {
				if isNestedMultipart(key, value) {
					nestedMultipart = true
				}
				headersNames.Add(partName, fmt.Sprintf("%s: %s", key, value))
			}
		}
		if invalidHeaderName {
			v.MultipartStrictError().(*collections.Single).Set("1")
			return errors.New("multipart: invalid part header name (contains a space)")
		}
		fields := originFileName(p)
		if duplicateHeader || fields.duplicateParam {
			v.MultipartDuplicatePartHeader().(*collections.Single).Set("1")
		}
		if fields.invalidQuoting {
			v.MultipartInvalidQuoting().(*collections.Single).Set("1")
		}
		// Go's mime/multipart decodes a quoted-printable part and other readers
		// may decode any transfer encoding: the body is read differently.
		_, hasTransferEncoding := p.Header["Content-Transfer-Encoding"]
		quotedPrintable := strings.EqualFold(p.Header.Get("Content-Transfer-Encoding"), "quoted-printable")
		if duplicateHeader || nestedMultipart || fields.duplicateParam || fields.malformed || fields.invalidQuoting || hasTransferEncoding {
			v.MultipartStrictError().(*collections.Single).Set("1")
		}
		// Add, not Set: distinct parts sharing one "name" (e.g. a multi-file
		// input) must each keep their own filename visible to rules. Set
		// would let the last part silently overwrite the ones before it,
		// the same class of bypass this advisory already covers -- see
		// ModSecurity's GHSA-5pww-8rfg-9crf, which names this "a second,
		// distinct bypass" fixed by keeping MULTIPART_FILENAME/_NAME as
		// multi-valued collections rather than single overwritable slots.
		multipartNameCol.Add(partName, partName)
		if fields.filename != "" {
			multipartFilenameCol.Add(partName, fields.filename)
		}
		// altFilename is the reading a backend using different filename*
		// precedence than Coraza would resolve instead: added alongside the
		// primary one rather than picking a side, so a rule matches whichever
		// name is actually used downstream.
		if fields.altFilename != "" {
			multipartFilenameCol.Add(partName, fields.altFilename)
		}
		// The quoted-pair reading of a filename with a backslash is added the
		// same way, without a strict error: clients send Windows paths
		// (C:\dev\a.txt) there, so the backslash alone is not an attack.
		unescaped := fields.unescapedFilename
		if unescaped == fields.filename || unescaped == fields.altFilename {
			unescaped = ""
		}
		if unescaped != "" {
			multipartFilenameCol.Add(partName, unescaped)
		}
		if fields.hasExtended {
			multipartFilenameCharsetCol.Add(partName, fields.charset)
			multipartFilenameLanguageCol.Add(partName, fields.language)
		}
		// if is a file
		filename := fields.filename
		if filename == "" {
			// An extended "filename*" that decodes to the empty string (e.g.
			// filename*=utf-8'') next to a non-empty plain "filename" keeps the
			// part a file: PHP, python-multipart and formidable read the plain
			// "filename". Go's ReadForm reads a field (see alsoField), and the
			// part raises MULTIPART_STRICT_ERROR (see originFileName).
			filename = fields.altFilename
		}
		// A part without a non-empty plain "filename" is a field (S001
		// decision 1), whatever "filename*" says; see notFile.
		if filename != "" && !fields.notFile {
			// SecUploadFileLimit bounds the temp files: without it, a flood of
			// tiny file parts creates one temp file each. Past the limit the
			// part is still parsed and its name and size recorded, as in
			// ModSecurity, but its bytes are discarded instead of written to
			// disk, so later parts and fields are still inspected. Both flags
			// are set so rule 200003 rejects the request. Unlike ModSecurity,
			// every file part counts, with or without filesystem access (see
			// ADR-0081).
			overLimit := options.UploadFileLimit > 0 && fileCount >= options.UploadFileLimit
			if overLimit {
				v.MultipartFileLimitExceeded().(*collections.Single).Set("1")
				v.MultipartStrictError().(*collections.Single).Set("1")
			} else {
				fileCount++
			}
			var size int64
			var asField bytes.Buffer
			var src io.Reader = p
			if fields.alsoField {
				src = io.TeeReader(p, &asField)
			}
			seenUnexpectedEOF := false
			if environment.HasAccessToFS && !overLimit && options.SaveUploadedFiles {
				// Only copy file to temp when filesystem access is available, within the upload file limit, and saving uploaded files is enabled
				temp, err := os.CreateTemp(storagePath, "crzmp*")
				if err != nil {
					v.MultipartStrictError().(*collections.Single).Set("1")
					return err
				}
				sz, err := copyBuffered(tempWriter, temp, src)
				if cerr := temp.Close(); cerr != nil && err == nil {
					err = cerr
				}
				// Record the temp file before checking the copy/close error: it is
				// already on disk at this point on every path, and only a name in
				// FILES_TMPNAMES gets cleaned up when the transaction closes.
				addFileEntry(filesTmpNamesCol, partName, temp.Name())
				if err != nil {
					if !errors.Is(err, io.ErrUnexpectedEOF) {
						v.MultipartStrictError().(*collections.Single).Set("1")
						return err
					}
					flagUnexpectedEOF(v)
					seenUnexpectedEOF = true
				}
				size = sz
				// Go's mime/multipart hands the decoded content to the application,
				// so it is stored too, next to the bytes as sent that other backends read.
				if quotedPrintable {
					decoded, err := storeDecodedQP(storagePath, temp.Name())
					if decoded != "" {
						addFileEntry(filesTmpNamesCol, partName, decoded)
					}
					if err != nil {
						v.MultipartStrictError().(*collections.Single).Set("1")
						return err
					}
				}
			} else {
				sz, err := io.Copy(io.Discard, src)
				if err != nil {
					if !errors.Is(err, io.ErrUnexpectedEOF) {
						v.MultipartStrictError().(*collections.Single).Set("1")
						return err
					}
					flagUnexpectedEOF(v)
					seenUnexpectedEOF = true
				}
				size = sz
			}
			totalSize += size
			if fields.alsoField {
				// The copy Go reads as a field is an argument too, so it counts
				// against SecArgumentsLimit like any other field.
				addCountedField(p.FormName(), asField.String(), quotedPrintable)
			}
			// FILES, FILES_NAMES, FILES_SIZES and FILES_TMPNAMES are keyed by
			// the form field name, as in ModSecurity, so that FILES:<field> and
			// the other keyed selectors match the part they name. FILES and
			// FILES_SIZES get one value each per file name, so the n-th size
			// of a field belongs to its n-th file.
			addFileEntry(filesCol, partName, filename)
			addFileEntry(fileSizesCol, partName, fmt.Sprintf("%d", size))
			if fields.altFilename != "" && fields.altFilename != filename {
				// Same part, same bytes, same size -- just a second name a
				// differently-implemented backend might resolve instead.
				// (Skipped when equal to filename: that happens when
				// fields.filename was empty and altFilename was already
				// promoted to primary above -- not two distinct readings.)
				addFileEntry(filesCol, partName, fields.altFilename)
				addFileEntry(fileSizesCol, partName, fmt.Sprintf("%d", size))
			}
			if unescaped != "" {
				addFileEntry(filesCol, partName, unescaped)
				addFileEntry(fileSizesCol, partName, fmt.Sprintf("%d", size))
			}
			addFileEntry(filesNamesCol, partName, partName)
			filesCombinedSizeCol.(*collections.Single).Set(fmt.Sprintf("%d", totalSize))
			if seenUnexpectedEOF {
				break
			}
		} else {
			// if is a field
			data, err := io.ReadAll(p)
			if err != nil {
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					v.MultipartStrictError().(*collections.Single).Set("1")
					return err
				}
				flagUnexpectedEOF(v)
			}
			totalSize += int64(len(data))
			addCountedField(p.FormName(), string(data), quotedPrintable)
			filesCombinedSizeCol.(*collections.Single).Set(fmt.Sprintf("%d", totalSize))
			if errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
		}
	}
	// A bare LF on a framing line next to CRLF lines: a backend that splits
	// at CRLF only reads other headers than the reader above.
	if endings.sawBareLF && !endings.sawCRLF {
		// Bytes after the closing delimiter are never read above.
		if _, err := io.Copy(io.Discard, endings); err != nil {
			v.MultipartStrictError().(*collections.Single).Set("1")
			return err
		}
	}
	if endings.sawBareLF && endings.sawCRLF {
		v.MultipartStrictError().(*collections.Single).Set("1")
	}
	return nil
}

// storeDecodedQP writes the quoted-printable decoding of the file raw to a new
// temporary file and returns its name, also when a later write fails.
func storeDecodedQP(storagePath, raw string) (string, error) {
	in, err := os.Open(raw)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.CreateTemp(storagePath, "crzmp*")
	if err != nil {
		return "", err
	}
	// On a decoding error Go's reader fails; keep what was decoded up to it.
	_, _ = io.Copy(out, quotedprintable.NewReader(in))
	return out.Name(), out.Close()
}

// addField adds a field value to ARGS_POST, also under its PHP name. A
// quoted-printable value is added decoded as well, as Go's mime/multipart
// hands it to the application, next to the bytes as sent that other backends read.
func addField(col collection.Map, name, value string, quotedPrintable bool) {
	col.Add(name, value)
	addPHPAlias(col, name, value)
	if !quotedPrintable {
		return
	}
	// On a decoding error Go's reader fails; keep what was decoded up to it.
	decoded, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(value)))
	if string(decoded) != value {
		col.Add(name, string(decoded))
		addPHPAlias(col, name, string(decoded))
	}
}

// addFileEntry adds a value to one of the FILES collections under the form
// field name, and also under the name PHP files it under in $_FILES (dots and
// spaces folded to '_'), as addField does for ARGS_POST.
func addFileEntry(col collection.Map, field, value string) {
	col.Add(field, value)
	addPHPAlias(col, field, value)
}

// boundaryCounter passes reads through and counts non-overlapping occurrences
// of marker in the bytes read, including ones split across reads.
type boundaryCounter struct {
	r      io.Reader
	marker []byte
	carry  []byte
	buf    []byte
	count  int
}

func (c *boundaryCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && len(c.marker) > 0 {
		c.scan(p[:n])
	}
	return n, err
}

func (c *boundaryCounter) scan(chunk []byte) {
	c.buf = append(append(c.buf[:0], c.carry...), chunk...)
	pos := 0
	for {
		i := bytes.Index(c.buf[pos:], c.marker)
		if i < 0 {
			break
		}
		c.count++
		pos += i + len(c.marker)
	}
	keep := len(c.marker) - 1
	if keep > len(c.buf)-pos {
		keep = len(c.buf) - pos
	}
	c.carry = append(c.carry[:0], c.buf[len(c.buf)-keep:]...)
}

// total drains the unread rest of the body (the epilogue) and returns the count.
func (c *boundaryCounter) total() int {
	_, _ = io.Copy(io.Discard, c)
	return c.count
}

const (
	linePreamble = iota
	lineHeaders
	lineContent
	lineEpilogue
)

// lineEndings passes bytes through and records how lines end. Framing lines
// are delimiter lines, part header lines and the empty line closing a header
// block: sawBareLF is set when one ends in LF alone, sawCRLF when any line
// ends in CRLF.
type lineEndings struct {
	r         io.Reader
	delim     []byte
	state     int
	n         int  // bytes in the current line
	last      byte // last byte of the current line
	delimOK   bool // the current line can still be a delimiter line
	dashes    int  // dashes after the delimiter prefix
	blank     bool // blank seen after the delimiter prefix
	cr        bool // a CR was seen after the delimiter prefix
	sawBareLF bool
	sawCRLF   bool
}

func newLineEndings(r io.Reader, boundary string) *lineEndings {
	return &lineEndings{r: r, delim: []byte("--" + boundary), delimOK: true}
}

func (l *lineEndings) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	for rest := p[:n]; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			l.feed(rest)
			break
		}
		l.feed(rest[:i])
		l.endLine()
		rest = rest[i+1:]
	}
	return n, err
}

// isNestedMultipart reports whether a part header says the part is itself a
// multipart body with a boundary. Loose on purpose: backends differ on spelling.
func isNestedMultipart(header, value string) bool {
	if !strings.EqualFold(strings.TrimSpace(header), "Content-Type") {
		return false
	}
	value = strings.ToLower(value)
	return strings.Contains(value, "multipart/") && strings.Contains(value, "boundary")
}

// feed adds the bytes of a line, without its LF.
func (l *lineEndings) feed(seg []byte) {
	if len(seg) == 0 {
		return
	}
	if l.state == linePreamble || l.state == lineContent {
		for i := 0; i < len(seg) && l.delimOK; i++ {
			l.delimByte(seg[i], l.n+i)
		}
	}
	l.n += len(seg)
	l.last = seg[len(seg)-1]
}

func (l *lineEndings) delimByte(c byte, pos int) {
	switch {
	case pos < len(l.delim):
		l.delimOK = c == l.delim[pos]
	case c == '\r':
		l.cr = true
	case l.cr:
		l.delimOK = false
	case c == '-' && !l.blank && l.dashes < 2:
		l.dashes++
	case c == ' ' || c == '\t':
		l.blank = true
	default:
		l.delimOK = false
	}
}

func (l *lineEndings) endLine() {
	crlf := l.n > 0 && l.last == '\r'
	empty := l.n == 0 || (l.n == 1 && crlf)
	isDelim := l.delimOK && l.n >= len(l.delim) && l.dashes != 1
	framing := false
	switch l.state {
	case linePreamble, lineContent:
		if isDelim {
			framing = true
			l.state = lineHeaders
			if l.dashes == 2 {
				l.state = lineEpilogue
			}
		}
	case lineHeaders:
		framing = true
		if empty {
			l.state = lineContent
		}
	}
	if crlf {
		l.sawCRLF = true
	} else if framing {
		l.sawBareLF = true
	}
	l.n, l.last, l.delimOK, l.dashes, l.blank, l.cr = 0, 0, true, 0, false, false
}

// flagUnexpectedEOF records that a part ended mid-content (io.ErrUnexpectedEOF)
// by setting MULTIPART_STRICT_ERROR, unless the request body was cut by
// SecRequestBodyLimit under ProcessPartial (INBOUND_DATA_ERROR=1). A body
// that arrives truncated is a parser-disagreement risk and must fail rule
// 200003, but a body the WAF truncated itself is not: the backend still receives
// it in full, and ProcessPartial already accepts that the bytes past the limit go uninspected.
// Flagging it would make rule 200003 reject most oversized multipart bodies,
// since a limit set in bytes usually lands inside a part's content.
// INBOUND_DATA_ERROR is also set by a body that ends exactly at the limit with
// nothing cut. That body is not flagged either: telling the two apart would need
// a read past the limit, and would gain nothing, since the same malformed body
// padded by one byte is cut by the limit and not flagged anyway.
func flagUnexpectedEOF(v plugintypes.TransactionVariables) {
	if v.InboundDataError().Get() == "1" {
		return
	}
	v.MultipartStrictError().(*collections.Single).Set("1")
}

func (mbp *multipartBodyProcessor) ProcessResponse(_ io.Reader, _ plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	return nil
}

var (
	_ plugintypes.BodyProcessor = (*multipartBodyProcessor)(nil)
)

// filenameFields holds the effective filename of a multipart Part, plus the
// RFC 5987 charset/language its Content-Disposition "filename*" parameter
// declared, if any (both empty when the part has no "filename*").
type filenameFields struct {
	filename string
	// altFilename is the plain "filename" parameter's value when a
	// well-formed "filename*" was also present and picked a different value.
	// A rule-visible backend may resolve either reading depending on its own
	// parser, so both are surfaced (see originFileName) rather than the
	// engine silently discarding one. Empty when there is only one reading.
	altFilename string
	// unescapedFilename is the quoted plain "filename" read with RFC 9110
	// quoted-pair rules, where a backslash escapes any character: Go keeps
	// the backslash in "shell.p\hp", Werkzeug reads
	// "shell.php". Empty when the value has no such backslash.
	unescapedFilename string
	charset           string
	language          string
	// hasExtended reports whether a well-formed "filename*" parameter was
	// found, independent of whether charset/language themselves are empty
	// (language is optional and legitimately blank even when present).
	hasExtended bool
	// alsoField reports that some backends read this part as a field while
	// it is a file here (see originFileName), so its content is also exposed
	// in ARGS_POST.
	alsoField bool
	// notFile reports that the part names a file only through "filename*"
	// (or an RFC 2231 continuation of it), with no non-empty plain
	// "filename". PHP and python-multipart ignore "filename*" and read such a
	// part as a field, so it is a field here too, and malformed is set.
	notFile bool
	// malformed reports that a Content-Disposition header was present but
	// could not be parsed, or carried a "filename*" that did not match the
	// RFC 5987 "charset'[language]'value" shape at all, or held an RFC 2047
	// encoded-word, or named a file only through "filename*" (see notFile).
	// The part is still
	// processed with whatever plain "filename" could be recovered; the flag
	// exists so the caller can raise MULTIPART_STRICT_ERROR rather than
	// dropping the discrepancy silently.
	malformed bool
	// duplicateParam reports that a parameter name appeared more than once
	// in the Content-Disposition header (e.g. two "filename" parameters).
	duplicateParam bool
	// invalidQuoting reports the quoting problems found in a part's
	// Content-Disposition: "filename*" wrapped in a quoted-string, which RFC
	// 5987 does not permit for ext-value; a single quote outside a quoted
	// value; a quoted value closed right after an escaped backslash; a
	// backslash inside a quoted "name"; or an unquoted "name", "filename" or
	// "filename*" holding '{', '}' or '*'. The value is still used (a quoted
	// "filename*" unwrapped, see originFileName) rather than dropped, but the
	// flag lets the caller raise MULTIPART_INVALID_QUOTING/STRICT_ERROR for
	// the discrepancy. The same backslash in the Content-Type boundary is
	// flagged by ProcessRequest itself.
	invalidQuoting bool
}

// originFileName returns the effective filename of the Part's
// Content-Disposition header, together with the charset/language declared by
// an RFC 5987 extended "filename*" parameter, if present.
//
// This intentionally does not rely on mime.ParseMediaType's own handling of
// "filename*": the stdlib only decodes it when the declared charset is
// exactly "us-ascii" or "utf-8" (mime/mediatype.go's decode2231Enc), silently
// leaving any other charset -- including "iso-8859-1", which RFC 5987
// explicitly permits -- undecoded, with no error and no way for a caller to
// detect it happened. That let an attacker present a decoy plain "filename"
// to Coraza while the real filename, carried in "filename*" under an
// unrecognized charset, reached the backend untouched. See
// GHSA-3wr7-993q-jrff.
//
// mime.ParseMediaType is still used for overall header validation (rejecting
// malformed headers and conflicting duplicate parameters); findFilenameStar
// independently locates "filename*" in the same raw header text to extract
// its charset/language/value without that restriction. Per RFC 7578 section
// 4.2, when both are present "filename*" is authoritative over "filename" for
// the primary filename field -- but a backend that itself does not implement
// that precedence (or implements it differently) may resolve the plain
// "filename" instead, so the discarded reading is returned as altFilename
// rather than dropped: the caller adds both to FILES/MULTIPART_FILENAME so a
// rule catches either interpretation.
//
// The charset and language are exposed as-is (not validated against the RFC
// 5987 grammar, and not used to transcode the filename -- it is always the
// raw percent-decoded bytes). A malformed "filename*" (not matching the
// "charset'[language]'value" shape at all) falls back to the plain "filename"
// parameter with empty charset/language, and reports itself through the
// malformed field so the discrepancy is still visible to rules.
func originFileName(p *multipart.Part) filenameFields {
	cd := p.Header.Get("Content-Disposition")
	var f filenameFields

	disposition, dispositionParams, err := mime.ParseMediaType(cd)
	if err != nil {
		// A part with no Content-Disposition at all simply carries no
		// filename; only a header that is present but unparseable is a
		// discrepancy worth surfacing.
		if cd != "" {
			f.malformed = true
			f.duplicateParam = hasDuplicateParam(cd)
		}
		return f
	}
	f.invalidQuoting = hasBackslashBeforeClosingQuote(cd) || hasSingleQuote(cd) || hasBackslashInQuotedName(cd)
	// ParseMediaType folds the type and parameter names; other parsers read
	// them as written, so any such spelling is flagged.
	if disposition != "form-data" || hasUnexpectedParamName(cd) {
		f.malformed = true
	}
	// A backend may decode an RFC 2047 encoded-word in a name or filename that
	// the stdlib leaves as text; flag it so MULTIPART_STRICT_ERROR fires.
	if hasEncodedWord(strings.ReplaceAll(cd, `\`, "")) {
		f.malformed = true
	}
	// Regex-based backends only see a filename written as "; filename=...";
	// flag any other spelling next to a filename instead of trusting the stdlib.
	rawFilename, hasFilename := findParam(cd, "filename")
	if hasFilename && hasLooseParamSpacing(cd) {
		f.malformed = true
	}
	// Go skips white space after the '=' of name, but other parsers keep it
	// in the name or miss the parameter, so the field has another name there.
	if hasSpaceAfterNameEquals(cd) {
		f.malformed = true
	}
	// Go accepts '{', '}' and '*' in an unquoted name, filename or filename*
	// value, but Werkzeug drops a value with '{' or '}' (not RFC 9110 token
	// characters, nor RFC 5987 attr-chars), so the part is a field or has
	// another name there. '*' is hardening: Python's email package reads it as
	// RFC 2231 syntax under policy.default and policy.HTTP, not under the
	// default compat32. Browsers always quote the value.
	for _, key := range []string{"name", "filename", "filename*"} {
		if raw, ok := findParam(cd, key); ok && !strings.HasPrefix(raw, `"`) && strings.ContainsAny(raw, "{}*") {
			f.invalidQuoting = true
		}
	}
	f.unescapedFilename = unquotePairs(rawFilename)
	plainFilename := dispositionParams["filename"]
	f.filename = plainFilename

	raw, ok := findFilenameStar(cd)
	if !ok {
		if hasFilenameContinuation(cd) {
			// An RFC 2231 numbered continuation ("filename*0=", "filename*0*=",
			// ...) is not reassembled and decoded here -- a form real browsers
			// never emit, resolved by only a minority of backends (e.g.
			// Werkzeug/Flask). mime.ParseMediaType partially handles a single
			// continuation piece itself, blanking or silently overwriting
			// dispositionParams["filename"] with the continuation's own
			// (possibly still-encoded) value -- reliably for a utf-8/us-ascii
			// continuation, but unreliably otherwise (see the bare "filename*"
			// handling above). Neither reading is dropped: "filename" is
			// reparsed directly from the raw header as the primary value, and
			// plainFilename (mime.ParseMediaType's own, possibly
			// continuation-resolved reading) is kept as altFilename when it
			// differs, so a rule matches whichever one a given backend
			// actually resolves -- the same "don't pick a side" principle
			// already applied to the bare "filename*" case. malformed is still
			// set so MULTIPART_STRICT_ERROR fires: Coraza does not reassemble
			// or decode the continuation itself, so its own resolved value may
			// still disagree with a backend that does. See GHSA-3wr7-993q-jrff
			// review.
			f.malformed = true
			f.notFile = !hasPlainFilename(cd)
			if rawPlain, pok := findParam(cd, "filename"); pok {
				if unquoted, wasQuoted := unquoteIfQuoted(rawPlain); wasQuoted {
					rawPlain = unquoted
				}
				f.filename = rawPlain
				if plainFilename != "" && plainFilename != rawPlain {
					f.altFilename = plainFilename
				}
				// Go replaces the plain "filename" with the continuation's
				// value; when that is empty (decoded to "", or a charset Go
				// cannot decode) Go reads a field, so expose it in both.
				if rawPlain != "" && plainFilename == "" {
					f.alsoField = true
				}
			}
		}
		return f
	}
	// A continuation alongside a bare "filename*" is not reassembled either,
	// and Werkzeug/Flask lets the continuation win over both "filename*" and
	// "filename", so the value a backend resolves may be one Coraza never
	// exposes. Flag it the same way as the continuation-only case above.
	if hasFilenameContinuation(cd) {
		f.malformed = true
	}
	// RFC 5987 does not permit ext-value to be a quoted-string, but a
	// general Content-Disposition parameter parser -- Go's mime.ParseMediaType
	// included -- accepts a quoted-string for any parameter, filename*
	// included. Matching that keeps Coraza's parsed value the same as what
	// the backend resolves; without it, the literal quote characters end up
	// inside the filename and charset, breaking anchored rules. See
	// GHSA-3wr7-993q-jrff. The quoting is still invalid RFC 5987, though, so
	// it is surfaced via MULTIPART_INVALID_QUOTING rather than accepted
	// silently -- ModSecurity's equivalent parser rejects a quoted filename*
	// outright rather than normalizing it.
	if unquoted, wasQuoted := unquoteIfQuoted(raw); wasQuoted {
		raw = unquoted
		f.invalidQuoting = true
	}
	parts := strings.SplitN(raw, "'", 3)
	if len(parts) != 3 {
		f.malformed = true
		f.notFile = !hasPlainFilename(cd)
		return f
	}
	filename, invalidEscape := percentDecodeLenient(parts[2])
	f.filename = filename
	f.charset, f.language, f.hasExtended = parts[0], parts[1], true
	// plainFilename (from dispositionParams) cannot be trusted for the
	// altFilename comparison: mime.ParseMediaType decodes "filename*" itself
	// for utf-8/us-ascii charsets and overwrites the "filename" map entry
	// with that same decoded value, so plainFilename may already equal
	// filename rather than reflect what the plain "filename" parameter
	// actually said. Parse it independently, the same way filename* already
	// is, instead of relying on the stdlib's own precedence handling.
	if rawPlain, ok := findParam(cd, "filename"); ok {
		if unquoted, wasQuoted := unquoteIfQuoted(rawPlain); wasQuoted {
			rawPlain = unquoted
		}
		if rawPlain != "" && rawPlain != filename {
			f.altFilename = rawPlain
		}
	}
	// Without a non-empty plain "filename" the part is a field to PHP and
	// python-multipart, which ignore "filename*", and a file to Go and
	// Werkzeug, which honour it. Only a plain "filename" makes a file, so
	// the part is a field here, and the ambiguity raises
	// MULTIPART_STRICT_ERROR (seclang-spec S001 decisions 1 and 3).
	if !hasPlainFilename(cd) {
		f.notFile = true
		f.malformed = true
	}
	// A decoded empty "filename*" next to a plain "filename" makes the part a
	// field for Go (the empty value replaces the plain one) while it is a file
	// here, so its content is exposed in both FILES and ARGS_POST.
	if isGoExtendedCharset(f.charset) && filename == "" && f.altFilename != "" {
		f.alsoField = true
	}
	// Backends disagree on an empty decoded "filename*" next to a plain
	// "filename", whatever the charset, so it is a strict error (seclang-spec
	// S001 decision 3).
	if filename == "" && f.altFilename != "" {
		f.malformed = true
	}
	// An unresolvable "%" escape leaves the raw bytes in place (see
	// percentDecodeLenient) rather than falling back to a decoy plain
	// filename, but it must still raise MULTIPART_STRICT_ERROR: a backend
	// decoding the same escape differently (or rejecting it outright, as
	// ModSecurity's GHSA-5pww-8rfg-9crf fix does) is exactly the kind of
	// discrepancy this advisory exists to surface.
	if invalidEscape {
		f.malformed = true
	}
	// The value is not converted to its charset, but bytes that the label
	// does not allow are flagged: any byte 0x80 or above under us-ascii, and a
	// C1 control (0x80-0x9F) under iso-8859-1, which decoders reject or read
	// as windows-1252, so the backend stores another file name.
	if hasBytesOutsideCharset(f.charset, filename) {
		f.malformed = true
	}
	return f
}

// hasBytesOutsideCharset reports a decoded filename* byte that its charset
// label does not allow: 0x80 or above under us-ascii, 0x80-0x9F under
// iso-8859-1. Other labels are left to the charset allow-list.
func hasBytesOutsideCharset(charset, value string) bool {
	var lo, hi byte
	switch strings.ToLower(charset) {
	case "us-ascii":
		lo, hi = 0x80, 0xFF
	case "iso-8859-1":
		lo, hi = 0x80, 0x9F
	default:
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] >= lo && value[i] <= hi {
			return true
		}
	}
	return false
}

// hasEncodedWord reports whether s may hold an RFC 2047 encoded-word: "=?"
// followed later by "?=". It is loose on purpose, decoders differ in tolerance.
func hasEncodedWord(s string) bool {
	_, rest, found := strings.Cut(s, "=?")
	return found && strings.Contains(rest, "?=")
}

// unquoteIfQuoted strips a surrounding RFC 2045 quoted-string from s,
// unescaping only a backslash before a quote or a backslash, and reports
// whether s was quoted at all. s is returned unchanged with ok=false when it
// is not a quoted-string (no surrounding double quotes).
func unquoteIfQuoted(s string) (unquoted string, ok bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s, false
	}
	inner := s[1 : len(s)-1]
	var buf strings.Builder
	buf.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		// Any other backslash is kept, as readers of a plain filename keep it.
		if inner[i] == '\\' && i+1 < len(inner) && (inner[i+1] == '"' || inner[i+1] == '\\') {
			i++
		}
		buf.WriteByte(inner[i])
	}
	return buf.String(), true
}

// unquotePairs returns the quoted-string s with every quoted-pair resolved,
// as RFC 9110 reads it: a backslash escapes the character after it, whatever
// it is. It returns "" when s is not quoted or holds no backslash, since the
// reading is then the same as Go's.
func unquotePairs(s string) string {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' || !strings.Contains(s, `\`) {
		return ""
	}
	inner := s[1 : len(s)-1]
	var buf strings.Builder
	buf.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
		}
		buf.WriteByte(inner[i])
	}
	return buf.String()
}

// findFilenameStar scans a Content-Disposition-style parameter list for a
// "filename*" parameter and returns its raw (still percent-encoded) value.
func findFilenameStar(s string) (rawValue string, ok bool) {
	return findParam(s, "filename*")
}

// hasFilenameContinuation reports whether s declares an RFC 2231 numbered
// continuation of "filename" -- a parameter named "filename*N" or
// "filename*N*" for some decimal N (e.g. "filename*0=", "filename*1*=") --
// as distinct from the bare "filename*" extended parameter itself.
func hasFilenameContinuation(s string) bool {
	found := false
	forEachParam(s, func(seg string) bool {
		key, _, ok := strings.Cut(seg, "=")
		if !ok {
			return true
		}
		key = strings.TrimSuffix(strings.TrimSpace(key), "*")
		digits, ok := strings.CutPrefix(strings.ToLower(key), "filename*")
		if !ok || digits == "" {
			return true
		}
		for _, c := range digits {
			if c < '0' || c > '9' {
				return true
			}
		}
		found = true
		return false
	})
	return found
}

// findParam scans a Content-Disposition-style parameter list for a parameter
// named key (case-insensitive) and returns its raw value, honoring
// quoted-string boundaries so that a ';' or the substring "key=" appearing
// inside another parameter's quoted value (e.g. a crafted plain "filename")
// is never mistaken for a parameter separator or name.
func findParam(s, key string) (rawValue string, ok bool) {
	forEachParam(s, func(seg string) bool {
		k, value, found := strings.Cut(seg, "=")
		if !found || !strings.EqualFold(strings.TrimSpace(k), key) {
			return true
		}
		rawValue, ok = strings.TrimSpace(value), true
		return false
	})
	return rawValue, ok
}

// hasDuplicateParam reports whether a parameter name occurs more than once in
// a Content-Disposition-style parameter list. It is only consulted once
// mime.ParseMediaType has already rejected the header -- the stdlib treats a
// repeated parameter name as a parse error -- so its allocation stays off the
// path taken by well-formed parts.
func hasDuplicateParam(s string) bool {
	// A set, not a slice: the header is attacker-controlled and can carry
	// hundreds of thousands of parameters, so a linear scan per key is
	// quadratic CPU.
	seen := map[string]struct{}{}
	duplicate := false
	forEachParam(s, func(seg string) bool {
		key, _, found := strings.Cut(seg, "=")
		if !found {
			return true
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if _, ok := seen[key]; ok {
			duplicate = true
			return false
		}
		seen[key] = struct{}{}
		return true
	})
	return duplicate
}

// hasBackslashBeforeClosingQuote reports whether a quoted string is closed
// right after an escaped backslash (x="\\"). Go ends the string there, but other
// parsers read the quote as escaped and merge the next parameters into it.
func hasBackslashBeforeClosingQuote(s string) bool {
	inQuotes := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && inQuotes:
			i++ // an escaped character, which a closing quote is not
		case s[i] == '"':
			if inQuotes && s[i-1] == '\\' {
				return true
			}
			inQuotes = !inQuotes
		}
	}
	return false
}

// hasBackslashInQuotedName reports a backslash inside a quoted "name" value.
// Go keeps a backslash before a non-special character (name="i\d" is "i\d"),
// while backends that implement RFC 9110 quoted-pair drop it ("id"), so the
// two read different field names.
func hasBackslashInQuotedName(s string) bool {
	raw, ok := findParam(s, "name")
	return ok && strings.HasPrefix(raw, `"`) && strings.Contains(raw, `\`)
}

// hasUnexpectedParamName reports whether a parameter name is written as
// anything other than exactly "name", "filename" or "filename*".
func hasUnexpectedParamName(s string) bool {
	found := false
	forEachParam(s, func(seg string) bool {
		// The disposition type has no "=" and is skipped.
		key, _, ok := strings.Cut(seg, "=")
		if !ok {
			return true
		}
		switch strings.TrimLeft(key, " \t") {
		case "name", "filename", "filename*":
		default:
			found = true
		}
		return !found
	})
	return found
}

// hasSingleQuote reports a single quote outside a double-quoted value, which
// other parsers read as opening a quoted string. The charset and language
// quotes of a filename* parameter (at most two) are not counted.
func hasSingleQuote(s string) bool {
	if !strings.Contains(s, "'") {
		return false
	}
	found := false
	forEachParam(s, func(seg string) bool {
		key, value, _ := strings.Cut(seg, "=")
		if strings.HasPrefix(strings.TrimSpace(value), `"`) {
			value = ""
		}
		quotes := strings.Count(value, "'")
		k := strings.ToLower(strings.TrimSpace(key))
		if quotes <= 2 && strings.HasPrefix(k, "filename") && strings.HasSuffix(k, "*") {
			quotes = 0
		}
		found = quotes > 0 || strings.Contains(key, "'")
		return !found
	})
	return found
}

// hasLooseParamSpacing reports whether a parameter is written other than as
// "; name=value": no or extra white space behind the ';', white space around
// the '=' or before the next ';', or an empty segment. Quoted values are ignored.
func hasLooseParamSpacing(s string) bool {
	first := true
	loose := false
	forEachParam(s, func(seg string) bool {
		if first {
			first = false // the disposition type, not a parameter
			return true
		}
		name, value, found := strings.Cut(seg, "=")
		name, spaced := strings.CutPrefix(name, " ")
		loose = !found || !spaced || name != strings.TrimSpace(name) || value != strings.TrimSpace(value)
		return !loose
	})
	return loose
}

// hasSpaceAfterNameEquals reports white space right after the '=' of the
// name parameter.
func hasSpaceAfterNameEquals(s string) bool {
	found := false
	forEachParam(s, func(seg string) bool {
		key, value, ok := strings.Cut(seg, "=")
		// Go skips any Unicode white space around the name and after the
		// '=' (unicode.IsSpace), a non-breaking space included, so check the
		// same set.
		if ok && strings.TrimFunc(key, unicode.IsSpace) == "name" && value != strings.TrimLeftFunc(value, unicode.IsSpace) {
			found = true
		}
		return !found
	})
	return found
}

// forEachParam walks a Content-Disposition-style parameter list, calling fn
// with each "name=value" segment, and stops early when fn returns false.
func forEachParam(s string, fn func(seg string) bool) {
	inQuotes := false
	segStart := 0
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && inQuotes:
			i++ // an escaped character inside a quoted-string is never a boundary
		case s[i] == '"':
			inQuotes = !inQuotes
		case s[i] == ';' && !inQuotes:
			if !fn(s[segStart:i]) {
				return
			}
			segStart = i + 1
		}
	}
	fn(s[segStart:])
}

// percentDecodeLenient percent-decodes %XX escapes in s. A '%' not followed
// by two valid hex digits is left untouched rather than rejecting the whole
// value: this feeds a rule-matching string, not a filesystem path, so making
// a malformed escape visible as-is is preferable to hiding it behind an
// error and falling back to a possibly attacker-controlled decoy filename.
// invalidEscape reports whether such an unresolvable "%" was found, so the
// caller can still raise MULTIPART_STRICT_ERROR for the discrepancy.
func percentDecodeLenient(s string) (decoded string, invalidEscape bool) {
	if !strings.Contains(s, "%") {
		return s, false
	}
	var buf strings.Builder
	buf.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok := fromHex(s[i+1]); ok {
				if lo, ok := fromHex(s[i+2]); ok {
					buf.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		buf.WriteByte(s[i])
		if s[i] == '%' {
			invalidEscape = true
		}
	}
	return buf.String(), invalidEscape
}

func fromHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func init() {
	RegisterBodyProcessor("multipart", func() plugintypes.BodyProcessor {
		return &multipartBodyProcessor{}
	})
}

// unquotedBoundaryNeedsQuoting reports whether the boundary parameter is
// unquoted and holds a character other than a letter, a digit or "+_-.", or
// is sent in RFC 2231 form (boundary*0=, boundary*=).
// mime.ParseMediaType accepts any RFC 2045 token there, apostrophe included,
// but other parsers strip apostrophes (reading RFC 2231 charset'lang'value)
// or end the value early, and split the body at another delimiter.
// mime.ParseMediaType also builds the boundary from RFC 2231 sections, which
// other parsers decode differently or ignore in favour of a plain boundary=.
// No client sends a boundary that way, so any such parameter is flagged.
func unquotedBoundaryNeedsQuoting(contentType string) bool {
	const name = "boundary*"
	rfc2231 := false
	forEachParam(contentType, func(seg string) bool {
		k, _, found := strings.Cut(seg, "=")
		k = strings.TrimSpace(k)
		if found && len(k) >= len(name) && strings.EqualFold(k[:len(name)], name) {
			rfc2231 = true
			return false
		}
		return true
	})
	if rfc2231 {
		return true
	}
	raw, ok := findParam(contentType, "boundary")
	if !ok || strings.HasPrefix(raw, `"`) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '+', c == '_', c == '-', c == '.':
		default:
			return true
		}
	}
	return false
}

// substringBoundary returns the boundary a parser that searches the header for
// the word "boundary" would use, or "" when such a parser finds none.
func substringBoundary(contentType string) string {
	const name = "boundary"
	i := strings.Index(contentType, name)
	for j := 0; i < 0 && j+len(name) <= len(contentType); j++ {
		if strings.EqualFold(contentType[j:j+len(name)], name) {
			i = j
		}
	}
	if i < 0 {
		return ""
	}
	rest := contentType[i+len(name):]
	eq := strings.IndexByte(rest, '=')
	if eq < 0 {
		return ""
	}
	value := rest[eq+1:]
	if strings.HasPrefix(value, `"`) {
		value = value[1:]
		end := strings.IndexByte(value, '"')
		if end < 0 {
			return ""
		}
		return value[:end]
	}
	if end := strings.IndexAny(value, ",;"); end >= 0 {
		value = value[:end]
	}
	// White space before the next parameter is not part of the value for any parser.
	return strings.TrimRight(value, " \t")
}

// copyBuffered copies src to dst through bw so that many tiny reads become few
// writes. The wrapper hides dst's ReadFrom, which would bypass the buffer.
func copyBuffered(bw *bufio.Writer, dst io.Writer, src io.Reader) (int64, error) {
	bw.Reset(struct{ io.Writer }{dst})
	n, err := io.Copy(bw, src)
	if ferr := bw.Flush(); ferr != nil && err == nil {
		err = ferr
	}
	return n, err
}

// isGoExtendedCharset reports whether mime.ParseMediaType decodes a
// "filename*" with this charset (utf-8 and us-ascii only).
func isGoExtendedCharset(charset string) bool {
	switch strings.ToLower(charset) {
	case "utf-8", "us-ascii":
		return true
	}
	return false
}

// hasPlainFilename reports whether the header carries a non-empty plain
// "filename" parameter.
func hasPlainFilename(cd string) bool {
	raw, ok := findParam(cd, "filename")
	if !ok {
		return false
	}
	if unquoted, wasQuoted := unquoteIfQuoted(raw); wasQuoted {
		raw = unquoted
	}
	return raw != ""
}

// closingDelimiterWatcher passes the body through unchanged and records whether
// a line holding the closing delimiter ("--boundary--", optionally followed by
// white space) went by.
type closingDelimiterWatcher struct {
	r         io.Reader
	delimiter []byte
	line      []byte
	found     bool
}

func (w *closingDelimiterWatcher) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	rest := p[:n]
	for len(rest) > 0 {
		end := bytes.IndexByte(rest, '\n')
		chunk := rest
		if end >= 0 {
			chunk = rest[:end]
		}
		// keep room for 64 bytes of trailing white space and one more byte, so a line with other text never matches
		if room := len(w.delimiter) + 65 - len(w.line); room > 0 {
			if len(chunk) < room {
				room = len(chunk)
			}
			w.line = append(w.line, chunk[:room]...)
		}
		if end < 0 {
			break
		}
		w.endLine()
		rest = rest[end+1:]
	}
	return n, err
}

func (w *closingDelimiterWatcher) endLine() {
	if bytes.Equal(bytes.TrimRight(w.line, " \t\r"), w.delimiter) {
		w.found = true
	}
	w.line = w.line[:0]
}

// seen reports whether the closing delimiter line has been read, counting a
// last line that has no line feed.
func (w *closingDelimiterWatcher) seen() bool {
	if !w.found {
		w.endLine()
	}
	return w.found
}
