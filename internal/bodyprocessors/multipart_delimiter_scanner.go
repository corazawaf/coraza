// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"io"
)

// delimiterScanner passes the body through unchanged and notes lines that
// mime/multipart and other parsers (for example Python's cgi) read as
// different structure:
//   - text before the first delimiter line (mime/multipart skips it);
//   - a line that equals the delimiter once whitespace is stripped but is not
//     a delimiter line for mime/multipart (leading space, form feed, ...);
//   - a part ended by a bare LF in a body whose delimiter lines end in CRLF;
//   - text after the closing delimiter.
type delimiterScanner struct {
	r        io.Reader
	delim    []byte
	closing  []byte // delim followed by "--"
	line     []byte
	last     byte // last non-LF byte seen on the current line, even past overflow
	overflow bool
	started  bool
	closed   bool
	crlf     bool
	prevLF   bool
	flagged  bool
}

func newDelimiterScanner(r io.Reader, boundary string) *delimiterScanner {
	return &delimiterScanner{r: r, delim: []byte("--" + boundary), closing: []byte("--" + boundary + "--")}
}

func (s *delimiterScanner) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	for _, b := range p[:n] {
		if b != '\n' {
			// A longer delimiter line is flagged by partHeaderLineChecker.
			if len(s.line) < maxPartHeaderLine {
				s.line = append(s.line, b)
			} else {
				s.overflow = true
			}
			s.last = b
			continue
		}
		s.endLine(true)
	}
	return n, err
}

// finish handles a last line that has no line feed.
func (s *delimiterScanner) finish() {
	if len(s.line) > 0 || s.overflow {
		s.endLine(false)
	}
}

func (s *delimiterScanner) endLine(terminated bool) {
	raw := s.line
	overflow := s.overflow
	// cr reflects the true last byte of the line even when it was too long to
	// keep in full: truncating raw to maxPartHeaderLine bytes can silently drop
	// the \r that precedes the \n, which would otherwise misread a CRLF-ended
	// overflow line as a bare LF and corrupt the next line's consistency check.
	cr := s.last == '\r'
	s.line = s.line[:0]
	s.overflow = false
	s.last = 0

	line := bytes.TrimSuffix(raw, []byte("\r"))
	bareLF := terminated && !cr
	prevLF := s.prevLF
	s.prevLF = bareLF

	if overflow {
		return
	}
	delim, final := s.classify(line)
	if !delim {
		stripped := bytes.Trim(line, " \t\v\f\r")
		if bytes.Equal(stripped, s.delim) || bytes.Equal(stripped, s.closing) {
			s.flagged = true
		}
		blank := len(stripped) == 0
		if (!s.started || s.closed) && !blank {
			s.flagged = true
		}
		return
	}
	if s.closed {
		s.flagged = true
		return
	}
	if !s.started {
		s.started = true
		s.crlf = cr
	} else if s.crlf && prevLF {
		s.flagged = true
	}
	if final {
		s.closed = true
	}
}

// classify reports whether line is a delimiter line for mime/multipart (the
// delimiter, optionally followed by "--", then only spaces or tabs) and
// whether it is the closing one.
func (s *delimiterScanner) classify(line []byte) (delim, final bool) {
	if !bytes.HasPrefix(line, s.delim) {
		return false, false
	}
	rest := line[len(s.delim):]
	if bytes.HasPrefix(rest, []byte("--")) {
		final = true
		rest = rest[2:]
	}
	return len(bytes.Trim(rest, " \t")) == 0, final
}
