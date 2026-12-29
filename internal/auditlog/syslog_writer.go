// Copyright 2023 the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows && !plan9

package auditlog

import (
	"errors"
	"fmt"
	"log/syslog"
	"net/url"
	"path"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

var syslogDialer = syslog.Dial

// syslogWriteTimeout bounds how long one audit record may wait to be sent.
const syslogWriteTimeout = 1 * time.Second

// syslogMinSplitSize is the smallest piece an oversized record is cut into.
const syslogMinSplitSize = 1024

// syslogPieceIDBytes bounds the transaction id at the start of each piece.
const syslogPieceIDBytes = 128

var errSyslogTimeout = errors.New("syslog write timed out")

type Syslog interface {
	Err(string) error
	Info(string) error
	Close() error
}

// syslogWriter is used to write logs into syslog.
type syslogWriter struct {
	Syslog
	formatter plugintypes.AuditLogFormatter
	dialer    func(network, raddr string, p syslog.Priority, tag string) (Syslog, error)
	// record is held by one record at a time, so its pieces stay adjacent. It is
	// a channel and not a mutex, so the wait for it shares the record's timeout.
	record  chan struct{}
	timeout time.Duration
	// sending holds one slot: only one record is handed to log/syslog at a time.
	sending chan struct{}
}

// syslogEscaper escapes the bytes that collectors use as message delimiters,
// with the octal notation rsyslog uses for control characters.
var syslogEscaper = strings.NewReplacer("\r", "#015", "\n", "#012", "\x00", "#000")

func NewSyslogWriter() *syslogWriter {
	s := new(syslogWriter)
	s.timeout = syslogWriteTimeout
	s.sending = make(chan struct{}, 1)
	s.record = make(chan struct{}, 1)
	s.dialer = func(network, raddr string, p syslog.Priority, tag string) (Syslog, error) {
		return syslogDialer(network, raddr, p, tag)
	}

	return s
}

func (s *syslogWriter) Init(c plugintypes.AuditLogConfig) error {
	var network, raddr string
	if c.Target != "" {
		network, raddr = "tcp", c.Target
		// url.Parse also accepts "localhost:514", reading "localhost" as the
		// scheme and "514" as opaque data. Only a target that parses with no
		// opaque part ("udp://host:port", "unixgram:///path", "unixgram:/path")
		// selects the network; anything else is dialed over TCP as-is, unless it
		// asks for a transport with "://" and does not parse.
		u, err := url.Parse(c.Target)
		switch {
		case err == nil && u.Opaque == "":
			network, raddr = u.Scheme, path.Join(u.Host, u.Path)
		case err != nil && strings.Contains(c.Target, "://"):
			return fmt.Errorf("invalid syslog target %q: %w", c.Target, err)
		}
	}
	w, err := s.dialer(network, raddr, syslog.LOG_LOCAL0, "com.coraza.waf")
	if err != nil {
		return fmt.Errorf("syslog dial failure: %w", err)
	}
	s.Syslog = w

	s.formatter = c.Formatter

	return nil
}

func (s *syslogWriter) Write(al plugintypes.AuditLog) error {
	payload, err := s.formatter.Format(al)
	if err != nil {
		return fmt.Errorf("auditlog format failure: %w", err)
	}

	send, severity := s.Info, "info"
	if al.Transaction().IsInterrupted() {
		send, severity = s.Err, "error"
	}

	txID := al.Transaction().ID()

	// One syslog message per record. CR, LF and NUL are escaped, so request
	// data in the record cannot start a new message on a stream transport.
	msg := syslogEscaper.Replace(strings.TrimRight(string(payload), "\r\n"))
	// One timer bounds the whole record: the wait for other records, the slot and every piece.
	timeout := time.NewTimer(s.timeout)
	defer timeout.Stop()
	select {
	case s.record <- struct{}{}:
	case <-timeout.C:
		return fmt.Errorf("%s write failure: %w", severity, errSyslogTimeout)
	}
	defer func() { <-s.record }()
	if err := s.send(txID, msg, send, timeout.C); err != nil {
		return fmt.Errorf("%s write failure: %w", severity, err)
	}

	return nil
}

// send writes the record as one message. Only when the transport refuses it
// as too large (datagram targets) it is sent as consecutive pieces, each one
// starting with a prefix written here that names the transaction and the
// position, so that a piece never begins with bytes chosen by the client.
func (s *syslogWriter) send(txID, payload string, write func(string) error, timeout <-chan time.Time) error {
	err := s.boundedWrite(write, payload, timeout)
	if err == nil || !errors.Is(err, syscall.EMSGSIZE) {
		return err
	}
	for size := len(payload) / 2; size >= syslogMinSplitSize; size /= 2 {
		total := (len(payload) + size - 1) / size
		sent := 0
		for sent < total {
			start := sent * size
			end := min(start+size, len(payload))
			piece := fmt.Sprintf("[coraza audit log tx_id=%q part %d/%d] %s", pieceID(txID), sent+1, total, payload[start:end])
			perr := s.boundedWrite(write, piece, timeout)
			if perr != nil {
				if errors.Is(perr, syscall.EMSGSIZE) && sent == 0 {
					break // too large still, try smaller pieces
				}
				return perr
			}
			sent++
		}
		if sent == total {
			return nil
		}
	}
	return err
}

// pieceID returns the transaction id as the prefix of a piece names it. The
// client may choose the id: written whole, a long one makes every piece too
// large for the transport, however small the piece, and the record is lost.
// A long id is cut on a UTF-8 boundary and followed by a hash of the whole id;
// the record itself still carries the id in full.
func pieceID(id string) string {
	if len(id) <= syslogPieceIDBytes {
		return id
	}
	n := syslogPieceIDBytes - 1 - fileNameHashLen
	for n > 0 && !utf8.RuneStart(id[n]) {
		n--
	}
	return id[:n] + "-" + idHash(id)
}

// boundedWrite writes msg through write, waiting for the slot and the result
// only until timeout fires, so a stalled collector cannot hold the caller.
func (s *syslogWriter) boundedWrite(write func(string) error, msg string, timeout <-chan time.Time) error {
	select {
	case s.sending <- struct{}{}:
	case <-timeout:
		return errSyslogTimeout
	}

	done := make(chan error, 1)
	go func() {
		defer func() { <-s.sending }()
		done <- write(msg)
	}()

	select {
	case err := <-done:
		return err
	case <-timeout:
		return errSyslogTimeout
	}
}

var _ plugintypes.AuditLogWriter = (*syslogWriter)(nil)
