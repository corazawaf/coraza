// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"bytes"
	"testing"
)

func TestXMLDoctypeInternalSubset(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		wantErr bool
		want    []string
	}{
		{"quote in a processing instruction swallows the body",
			"<?xml version=\"1.0\"?>\n<!DOCTYPE lookup [<?x \"?>]>\n<lookup><user>1' UNION SELECT 1</user></lookup>\n<?x \"> ?>\n",
			true, nil},
		{"same without the closing instruction (cut inside the directive)",
			"<!DOCTYPE lookup [<?x \"?>]>\n<lookup><user>1' UNION SELECT 1</user></lookup>",
			true, nil},
		{"entity declaration", "<!DOCTYPE r [<!ENTITY e \"x\">]><r>a</r>", true, []string{"a"}},
		{"attribute default", "<!DOCTYPE r [<!ATTLIST r u CDATA \"1' UNION\">]><r/>", true, nil},
		{"decoy root", "<!DOCTYPE x [<?p \"?>]><x>1' UNION SELECT<!-- \">><x> --></x>", true, nil},
		{"plain document", "<r><u>1' UNION</u></r>", false, []string{"1' UNION"}},
		{"doctype without internal subset", "<!DOCTYPE r SYSTEM \"r.dtd\"><r>a</r>", false, []string{"a"}},
		{"doctype html", "<!DOCTYPE html><html><body>a</body></html>", false, []string{"a"}},
		{"cut after the root element", "<r><u>abc", false, []string{"abc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, contents, err := readXML(bytes.NewReader([]byte(tc.input)))
			if (err != nil) != tc.wantErr {
				t.Fatalf("error: got %v, want error=%v", err, tc.wantErr)
			}
			if !tc.wantErr || tc.want == nil {
				return
			}
			if len(contents) != len(tc.want) || contents[0] != tc.want[0] {
				t.Errorf("contents: got %v, want %v", contents, tc.want)
			}
		})
	}
}
