// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"io"
)

// headerFoldingScanner passes the body through unchanged and notes whether a
// part header line starts with a space or a tab. mime/multipart joins such a
// line to the one before it, while other parsers may end the header block there.
type headerFoldingScanner struct {
	r        io.Reader
	delim    []byte
	line     []byte
	overflow bool
	inHeader bool
	folded   bool
}

func newHeaderFoldingScanner(r io.Reader, boundary string) *headerFoldingScanner {
	return &headerFoldingScanner{r: r, delim: []byte("--" + boundary)}
}

func (s *headerFoldingScanner) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	for _, b := range p[:n] {
		if b != '\n' {
			// Longer header and delimiter lines are flagged by partHeaderLineChecker.
			if len(s.line) < maxPartHeaderLine {
				s.line = append(s.line, b)
			} else {
				s.overflow = true
			}
			continue
		}
		s.endLine()
		s.line = s.line[:0]
		s.overflow = false
	}
	return n, err
}

func (s *headerFoldingScanner) endLine() {
	line := bytes.TrimSuffix(s.line, []byte("\r"))
	if s.inHeader {
		switch {
		case len(line) == 0 && !s.overflow:
			s.inHeader = false
		case len(line) > 0 && (line[0] == ' ' || line[0] == '\t'):
			s.folded = true
		}
		return
	}
	if !s.overflow && bytes.HasPrefix(line, s.delim) &&
		len(bytes.Trim(line[len(s.delim):], " \t")) == 0 {
		s.inHeader = true
	}
}
