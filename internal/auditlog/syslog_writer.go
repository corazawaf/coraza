// Copyright 2023 the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows && !plan9

package auditlog

import (
	"fmt"
	"log/syslog"
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

var syslogDialer = syslog.Dial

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
	mux       sync.Mutex
}

// syslogEscaper escapes the bytes that collectors use as message delimiters,
// with the octal notation rsyslog uses for control characters.
var syslogEscaper = strings.NewReplacer("\r", "#015", "\n", "#012", "\x00", "#000")

func NewSyslogWriter() *syslogWriter {
	s := new(syslogWriter)
	s.dialer = func(network, raddr string, p syslog.Priority, tag string) (Syslog, error) {
		return syslogDialer(network, raddr, p, tag)
	}

	return s
}

func (s *syslogWriter) Init(c plugintypes.AuditLogConfig) error {
	var network, raddr string
	if c.Target != "" {
		network, raddr = "tcp", c.Target
		if u, err := url.Parse(c.Target); err == nil {
			network, raddr = u.Scheme, path.Join(u.Host, u.Path)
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

	// One syslog message per record. CR, LF and NUL are escaped, so request
	// data in the record cannot start a new message on a stream transport.
	msg := syslogEscaper.Replace(strings.TrimRight(string(payload), "\r\n"))
	s.mux.Lock()
	defer s.mux.Unlock()
	if err := send(msg); err != nil {
		return fmt.Errorf("%s write failure: %w", severity, err)
	}

	return nil
}

var _ plugintypes.AuditLogWriter = (*syslogWriter)(nil)
