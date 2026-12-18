// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"strings"
	"testing"
)

func TestXMLDeclaredEncoding(t *testing.T) {
	tests := []struct {
		name    string
		decl    string
		wantErr bool
	}{
		{"no encoding", `<?xml version="1.0"?>`, false},
		{"utf-8", `<?xml version="1.0" encoding="UTF-8"?>`, false},
		{"lower case utf-8", `<?xml version="1.0" encoding="utf-8"?>`, false},
		{"single quotes utf-8", `<?xml version='1.0' encoding='UTF-8'?>`, false},
		{"spaced utf-8", `<?xml version = "1.0" encoding = "UTF-8" ?>`, false},
		{"unspaced utf-7", `<?xml version="1.0" encoding="UTF-7"?>`, true},
		{"spaced both sides", `<?xml version="1.0" encoding = "UTF-7"?>`, true},
		{"space before equals", `<?xml version="1.0" encoding ="UTF-7"?>`, true},
		{"space after equals", `<?xml version="1.0" encoding= "UTF-7"?>`, true},
		{"tabs", "<?xml version=\"1.0\" encoding\t=\t\"UTF-7\"?>", true},
		{"newlines", "<?xml version=\"1.0\" encoding\n=\n\"UTF-7\"?>", true},
		{"single quotes spaced", `<?xml version="1.0" encoding = 'UTF-7'?>`, true},
		{"other encoding", `<?xml version="1.0" encoding = "HZ"?>`, true},
		{"encoding first", `<?xml encoding = "UTF-7" version="1.0"?>`, true},
		{"empty encoding", `<?xml version="1.0" encoding = ""?>`, true},
		{"unquoted value", `<?xml version="1.0" encoding = UTF-7?>`, true},
		{"junk before name", `<?xml version="1.0" junk encoding = "UTF-7"?>`, true},
		{"unclosed quote", `<?xml version="1.0" encoding = "UTF-7?>`, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readXML(strings.NewReader(tc.decl + "<a>x</a>"))
			if got := err != nil; got != tc.wantErr {
				t.Errorf("error = %v, want error %t", err, tc.wantErr)
			}
		})
	}
}
