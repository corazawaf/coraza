// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"io"
)

// maxPartHeaderLine is the length, line break included, from which a part
// header line is flagged: backends that cut long lines read it differently.
const maxPartHeaderLine = 4096

// partHeaderLineChecker passes the body through unchanged and sets tooLong
// when a line in a part header block, or a line that begins with the
// boundary, reaches maxPartHeaderLine bytes. A header block opens after any
// line that begins with the boundary and closes at the first empty line.
type partHeaderLineChecker struct {
	r         io.Reader
	dash      []byte
	start     []byte // first len(dash) bytes of the current line
	lineLen   int
	inHeaders bool
	tooLong   bool
}

func newPartHeaderLineChecker(r io.Reader, boundary string) *partHeaderLineChecker {
	dash := []byte("--" + boundary)
	return &partHeaderLineChecker{r: r, dash: dash, start: make([]byte, 0, len(dash))}
}

func (c *partHeaderLineChecker) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	for _, b := range p[:n] {
		c.lineLen++
		if b != '\n' && len(c.start) < len(c.dash) {
			c.start = append(c.start, b)
		}
		if c.lineLen >= maxPartHeaderLine && (c.inHeaders || bytes.Equal(c.start, c.dash)) {
			c.tooLong = true
		}
		if b != '\n' {
			continue
		}
		if c.inHeaders && (len(c.start) == 0 || (len(c.start) == 1 && c.start[0] == '\r')) {
			c.inHeaders = false
		} else if bytes.Equal(c.start, c.dash) {
			c.inHeaders = true
		}
		c.lineLen = 0
		c.start = c.start[:0]
	}
	return n, err
}
