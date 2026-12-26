// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

const (
	// maxFileNameBytes is the longest file name, in bytes, that common
	// filesystems accept (NAME_MAX on ext4, XFS and others). A name up to this
	// length is tried as it is, so the names in use so far do not change.
	maxFileNameBytes = 255
	// shortFileNameBytes is the length of a shortened file name. It leaves room
	// below maxFileNameBytes for the suffix that tells two records apart, and for
	// tools that append one of their own (e.g. ".gz").
	shortFileNameBytes = 200
	// fileNameHashLen is the number of hex characters of the id's SHA-256 kept
	// in a shortened file name (128 bits).
	fileNameHashLen = 32
	// sameNameAttempts is how many random suffixes are tried for a record whose
	// file name is taken.
	sameNameAttempts = 3
)

// The forms of an audit file name, in the order they are tried.
const (
	// nameWithID is prefix+id, the name used whenever the filesystem takes it.
	nameWithID = iota
	// nameWithShortID keeps the start of the id, cut on a UTF-8 boundary, and
	// adds a hash of the whole id. It is for an id too long for a file name.
	nameWithShortID
	// nameWithHash has only the hash of the id. It is for a filesystem that
	// refuses the other two: a lower name limit, or bytes it does not accept.
	nameWithHash
	nameForms
)

// auditFileName returns the file name of the given form for the record of id,
// or "" when that form does not apply to it.
func auditFileName(prefix, id string, form int) string {
	switch form {
	case nameWithID:
		if len(prefix)+len(id) > maxFileNameBytes || !idInFileName(id) {
			return ""
		}
		return prefix + id
	case nameWithShortID:
		if !idInFileName(id) {
			return ""
		}
		if len(prefix)+len(id) <= shortFileNameBytes {
			// Nothing to shorten.
			return ""
		}
		n := max(shortFileNameBytes-len(prefix)-1-fileNameHashLen, 0)
		for n > 0 && !utf8.RuneStart(id[n]) {
			n--
		}
		return prefix + id[:n] + "-" + idHash(id)
	default:
		return prefix + idHash(id)
	}
}

// idInFileName reports whether id may be part of a file name. On Windows a ':'
// in a name addresses an alternate data stream of the file named before it:
// the write succeeds, but the record is not a file of the storage directory.
// Any other name Windows refuses fails to open, and the next form is tried.
func idInFileName(id string) bool {
	return runtime.GOOS != "windows" || !strings.Contains(id, ":")
}

// idHash returns the part of a file name that stands for the whole id.
func idHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])[:fileNameHashLen]
}

// createAuditFile creates the file for the record of id in dir. An id, which the
// client may choose, must not make the record unwritable or replace another one:
// when the filesystem refuses a name the next form is tried, and a file is never
// reused (see createNew).
func (cl concurrentWriter) createAuditFile(dir, prefix, id string) (*os.File, error) {
	var (
		f   *os.File
		err error
	)
	for form := range nameForms {
		name := auditFileName(prefix, id, form)
		if name == "" {
			continue
		}
		if f, err = cl.createNew(path.Join(dir, name)); err == nil {
			return f, nil
		}
	}
	return nil, err
}

// createNew creates the file name, which must not exist. A name that is taken
// belongs to another record: one with the same id in the same second, or with
// an id that is the shortened name of this one. The record then gets a random
// suffix instead of replacing the other.
func (cl concurrentWriter) createNew(name string) (*os.File, error) {
	const flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	f, err := os.OpenFile(name, flags, cl.logFileMode)
	for range sameNameAttempts {
		if !errors.Is(err, fs.ErrExist) {
			break
		}
		f, err = os.OpenFile(name+"-"+rand.Text(), flags, cl.logFileMode)
	}
	return f, err
}

// indexEscaper keeps each index entry on one line and its quoted field intact.
var indexEscaper = strings.NewReplacer(`\`, `\\`, "\r", `\r`, "\n", `\n`, `"`, `\"`)

type concurrentWriter struct {
	mux         *sync.RWMutex
	log         *log.Logger
	logDir      string
	logDirMode  fs.FileMode
	logFileMode fs.FileMode
	formatter   plugintypes.AuditLogFormatter
	io.Closer
}

func (cl *concurrentWriter) Init(c plugintypes.AuditLogConfig) error {
	if c.Target == "" {
		cl.Closer = NoopCloser
		return nil
	}

	cl.logFileMode = c.FileMode
	cl.logDir = c.Dir
	cl.logDirMode = c.DirMode
	cl.formatter = c.Formatter
	cl.mux = &sync.RWMutex{}

	f, err := os.OpenFile(c.Target, os.O_CREATE|os.O_WRONLY|os.O_APPEND, cl.logFileMode)
	if err != nil {
		return err
	}
	cl.Closer = f

	cl.log = log.New(f, "", 0)
	return nil
}

func (cl concurrentWriter) Write(al plugintypes.AuditLog) error {
	if cl.formatter == nil {
		return nil
	}

	formattedAL, err := cl.formatter.Format(al)
	if err != nil {
		return err
	}

	if len(formattedAL) == 0 {
		return nil
	}

	// 192.168.3.130 192.168.3.1 - - [22/Aug/2009:13:24:20 +0100] "GET / HTTP/1.1" 200 56 "-" "-" SojdH8AAQEAAAugAQAAAAAA "-" /20090822/20090822-1324/20090822-132420-SojdH8AAQEAAAugAQAAAAAA 0 1248
	t := time.Unix(0, al.Transaction().UnixTimestamp())

	ymd := t.Format("20060102")
	ymdhm := ymd + t.Format("-1504")
	id := al.Transaction().ID()
	if strings.ContainsFunc(id, func(r rune) bool { return r == '/' || r == '\\' || r < 0x20 || r == 0x7f }) {
		return errors.New("transaction id cannot be used in an audit log file name")
	}

	logdir := path.Join(cl.logDir, ymd, ymdhm)
	if err := os.MkdirAll(logdir, cl.logDirMode); err != nil {
		return err
	}

	f, err := cl.createAuditFile(logdir, ymdhm+t.Format("05")+"-", id)
	if err != nil {
		return err
	}
	filepath := f.Name()
	_, err = f.Write(formattedAL)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s - - [%s]",
		indexEscaper.Replace(al.Transaction().ClientIP()),
		indexEscaper.Replace(al.Transaction().HostIP()),
		indexEscaper.Replace(al.Transaction().Timestamp()))
	if al.Transaction().HasRequest() {
		fmt.Fprintf(&sb,
			` "%s %s %s"`,
			indexEscaper.Replace(al.Transaction().Request().Method()),
			indexEscaper.Replace(al.Transaction().Request().URI()),
			indexEscaper.Replace(al.Transaction().Request().HTTPVersion()))
	}
	if al.Transaction().HasResponse() {
		fmt.Fprintf(&sb, ` %d`, al.Transaction().Response().Status())
	}
	fmt.Fprintf(&sb, " %s - %s", logEscaper.Replace(id), indexEscaper.Replace(filepath))

	cl.mux.Lock()
	defer cl.mux.Unlock()
	if err := cl.log.Output(2, sb.String()); err != nil {
		return fmt.Errorf("appending concurrent audit index entry: %w", err)
	}
	return nil
}

var _ plugintypes.AuditLogWriter = (*concurrentWriter)(nil)
