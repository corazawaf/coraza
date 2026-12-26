// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package auditlog

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestConcurrentWriterNoop(t *testing.T) {
	config := NewConfig()
	writer := &concurrentWriter{}
	if err := writer.Init(config); err != nil {
		t.Errorf("unexpected error: %s", err.Error())
	}

	if err := writer.Close(); err != nil {
		t.Errorf("unexpected error: %s", err.Error())
	}
}

func TestConcurrentWriterFailsOnInit(t *testing.T) {
	config := NewConfig()
	config.Target = "/unexisting.log"
	config.Dir = t.TempDir()
	config.FileMode = fs.FileMode(0777)
	config.DirMode = fs.FileMode(0777)
	config.Formatter = &jsonFormatter{}

	writer := &concurrentWriter{}
	if err := writer.Init(config); err == nil {
		t.Error("expected error")
	}
}

type mockFormatter struct {
	plugintypes.AuditLogFormatter
	formatted []byte
	err       error
}

func (ef mockFormatter) Format(plugintypes.AuditLog) ([]byte, error) {
	return ef.formatted, ef.err
}

func TestConcurrentWriter(t *testing.T) {
	t.Run("empty formatted", func(t *testing.T) {
		config := plugintypes.AuditLogConfig{
			Target:    os.DevNull,
			Formatter: mockFormatter{},
		}

		writer := &concurrentWriter{}
		if err := writer.Init(config); err != nil {
			t.Errorf("unexpected error: %v", err)
		}

		if err := writer.Write(nil); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("index write error", func(t *testing.T) {
		config := NewConfig()
		config.Dir = t.TempDir()
		config.Target = filepath.Join(config.Dir, "index.log")
		config.Formatter = &jsonFormatter{}
		writer := &concurrentWriter{}
		if err := writer.Init(config); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := writer.Close(); err != nil {
				t.Errorf("closing concurrent writer: %v", err)
			}
		})

		// Only the index write fails. The record file is still writable.
		reader, sink := io.Pipe()
		reader.Close()
		defer sink.Close()
		writer.log.SetOutput(sink)
		al := &Log{Transaction_: Transaction{ID_: "test123"}}
		if err := writer.Write(al); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("index write: got %v, want %v", err, io.ErrClosedPipe)
		} else if !strings.Contains(err.Error(), "appending concurrent audit index entry") {
			t.Errorf("missing write context: %v", err)
		}
	})

	t.Run("formatting error", func(t *testing.T) {
		config := plugintypes.AuditLogConfig{
			Target:    os.DevNull,
			Formatter: mockFormatter{err: errors.New("formatting error")},
		}

		writer := &concurrentWriter{}
		if err := writer.Init(config); err != nil {
			t.Errorf("unexpected error: %v", err)
		}

		if err := writer.Write(nil); err == nil {
			t.Errorf("expected error: %v", err)
		}
	})
}

func TestConcurrentWriterRejectsUnsafeID(t *testing.T) {
	for _, id := range []string{"../../../../../ESCAPED", `..\..\ESCAPED`, "a/b", "a\nEVIL 1.2.3.4 - - [forged]", "a\x00b"} {
		t.Run(id, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "audit")
			config := plugintypes.AuditLogConfig{
				Target:    filepath.Join(base, "index.log"),
				Dir:       dir,
				FileMode:  fs.FileMode(0644),
				DirMode:   fs.FileMode(0755),
				Formatter: &jsonFormatter{},
			}
			writer := &concurrentWriter{}
			if err := writer.Init(config); err != nil {
				t.Fatal(err)
			}
			defer writer.Close()

			al := &Log{Transaction_: Transaction{UnixTimestamp_: time.Now().UnixNano(), ID_: id}}
			if err := writer.Write(al); err == nil {
				t.Fatal("expected an error")
			} else if got, want := err.Error(), "transaction id cannot be used in an audit log file name"; got != want {
				t.Errorf("want %q, have %q", want, got)
			}
			if _, err := os.Stat(filepath.Join(base, "ESCAPED")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("audit record escaped the storage dir: %v", err)
			}
		})
	}
}

// A URI (or other request field) with a quote or line break must not let an
// attacker forge extra index-log fields or split the line in two.
func TestConcurrentWriterEscapesIndexLine(t *testing.T) {
	for name, uri := range map[string]string{
		"quote":      `/t?q=a"b`,
		"line break": "/t?q=a\r\nFORGED 1.2.3.4 - - [x]",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "index.log")
			config := plugintypes.AuditLogConfig{
				Target:    target,
				Dir:       dir,
				FileMode:  fs.FileMode(0777),
				DirMode:   fs.FileMode(0777),
				Formatter: &jsonFormatter{},
			}
			writer := &concurrentWriter{}
			if err := writer.Init(config); err != nil {
				t.Fatal(err)
			}
			defer writer.Close()

			al := &Log{Transaction_: Transaction{
				UnixTimestamp_: time.Now().UnixNano(),
				ID_:            "123",
				Request_:       &TransactionRequest{Method_: "GET", URI_: uri, HTTPVersion_: "HTTP/1.1"},
				Response_:      &TransactionResponse{Status_: 201},
			}}
			if err := writer.Write(al); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if lines := splitTrimmedLines(string(data)); len(lines) != 1 {
				t.Errorf("want one index line, have %d: %q", len(lines), data)
			}
		})
	}
}

func splitTrimmedLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func TestConcurrentWriterSuccess(t *testing.T) {
	ts := time.Now()
	prefix := ts.Format("20060102-150405") + "-"
	// Two ids identical far past any cut point, differing only at the end, so a
	// shortened name must still tell them apart. They are too long for a file
	// name in bytes (ext4, XFS) and in characters (APFS), and the multibyte
	// runes make a byte cut land inside a UTF-8 sequence unless it backs off.
	longID := "ab" + strings.Repeat("\u65e5", 250)
	tests := []struct {
		name string
		// ids of the records, all written with the same timestamp
		ids []string
		// exact file name expected; "" when the name is not prefix+id
		wantName string
		// longest file name allowed, in bytes
		maxNameLen int
	}{
		{name: "short id", ids: []string{"123"}, wantName: prefix + "123", maxNameLen: maxFileNameBytes},
		{name: "ids too long for a file name", ids: []string{longID + "1", longID + "2"}, maxNameLen: shortFileNameBytes},
		{name: "same id twice in the same second", ids: []string{"123", "123"}, maxNameLen: maxFileNameBytes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "audit.log")
			config := plugintypes.AuditLogConfig{
				Target:    target,
				Dir:       dir,
				FileMode:  fs.FileMode(0777),
				DirMode:   fs.FileMode(0777),
				Formatter: &jsonFormatter{},
			}
			writer := &concurrentWriter{}
			if err := writer.Init(config); err != nil {
				t.Fatal("failed to init concurrent logger", err)
			}
			defer writer.Close()

			var written []*Log
			for _, id := range tt.ids {
				expectedLog := &Log{
					Transaction_: Transaction{
						UnixTimestamp_: ts.UnixNano(),
						ID_:            id,
						Request_: &TransactionRequest{
							Method_:      "GET",
							URI_:         "/test",
							HTTPVersion_: "HTTP/1.1",
						},
						Response_: &TransactionResponse{
							Status_: 201,
						},
					},
				}
				if err := writer.Write(expectedLog); err != nil {
					t.Fatal("failed to write to logger: ", err)
				}
				written = append(written, expectedLog)
			}

			index, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			lines := splitTrimmedLines(string(index))
			if len(lines) != len(tt.ids) {
				t.Fatalf("want %d index lines, have %d: %q", len(tt.ids), len(lines), index)
			}
			seen := map[string]bool{}
			for i, line := range lines {
				// The line ends with the id, " - " and the path, which may hold blanks.
				sep := strings.LastIndex(line, " - ")
				if sep < 0 || !strings.HasSuffix(line[:sep], " "+tt.ids[i]) {
					t.Fatalf("index line does not carry the id %q and a path: %q", tt.ids[i], line)
				}
				logFile := line[sep+len(" - "):]
				if seen[logFile] {
					t.Errorf("two records share the audit file %q", logFile)
				}
				seen[logFile] = true
				if want := filepath.Join(dir, ts.Format("20060102"), ts.Format("20060102-1504")); filepath.Dir(logFile) != want {
					t.Errorf("audit file %q is not in %q", logFile, want)
				}
				name := filepath.Base(logFile)
				if tt.wantName != "" && name != tt.wantName {
					t.Errorf("want file name %q, have %q", tt.wantName, name)
				}
				if !strings.HasPrefix(name, prefix) || len(name) > tt.maxNameLen || !utf8.ValidString(name) {
					t.Errorf("invalid audit file name %q (%d bytes, at most %d)", name, len(name), tt.maxNameLen)
				}

				logData, err := os.ReadFile(logFile)
				if err != nil {
					t.Fatalf("failed to read audit file: %v", err)
				}
				actualLog := &Log{}
				if err := json.Unmarshal(logData, actualLog); err != nil {
					t.Fatalf("failed to parse json from concurrent audit log: %s", err.Error())
				}
				if !reflect.DeepEqual(written[i], actualLog) {
					expectedLogStr, _ := json.Marshal(written[i])
					t.Errorf("unexpected log entry, want:\n%s, have:\n%s", expectedLogStr, logData)
				}
			}
		})
	}
}
