// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/io"
)

func TestFromFile(t *testing.T) {
	addrok := []string{"127.0.0.1", "192.168.0.1", "192.168.0.253"}
	addrfail := []string{"127.0.0.2", "192.168.1.1"}

	opts := plugintypes.OperatorOptions{
		Arguments: filepath.Join("testdata", "op", "netranges.dat"),
		Path:      []string{"."},
		Root:      io.OSFS{},
	}
	ipm, err := newIPMatchFromFile(opts)
	if err != nil {
		t.Error("Cannot init ipmatchfromfile operator")
	}
	for _, ok := range addrok {
		t.Run(ok, func(t *testing.T) {
			if !ipm.Evaluate(nil, ok) {
				t.Errorf("Invalid result for single CIDR IpMatchFromFile")
			}
		})
	}

	for _, fail := range addrfail {
		t.Run(fail, func(t *testing.T) {
			if ipm.Evaluate(nil, fail) {
				t.Errorf("Invalid result for single CIDR IpMatchFromFile")
			}
		})
	}
}

func TestFromFileLongLine(t *testing.T) {
	data := "# " + strings.Repeat("x", 70000) + "\n10.0.0.1\n"
	ipm, err := newIPMatchFromFile(plugintypes.OperatorOptions{
		Arguments: "list.dat",
		Path:      []string{"."},
		Root:      fstest.MapFS{"list.dat": {Data: []byte(data)}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ipm.Evaluate(nil, "10.0.0.1") {
		t.Error("entry after a long line was not loaded")
	}
}
