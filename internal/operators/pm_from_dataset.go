// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.pmFromDataset

package operators

import (
	"fmt"

	ahocorasick "github.com/petar-dambovaliev/aho-corasick"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
)

// Description:
// Performs case-insensitive pattern matching like @pmFromFile but uses an in-memory dataset
// instead of reading from a file. The dataset must be provided at WAF initialization time.
// Like @pmFromFile, an entry may use the |hex| notation, e.g. "|3c|script"; a malformed hex
// part leaves the entry as written. An entry that decodes to white space alone adds no phrase.
// SecDataset skips lines starting with # before any decoding, so an entry such as "|23|include"
// is the phrase "#include", not a comment.
// Uses the Aho-Corasick algorithm for efficient multi-pattern matching.
//
// Arguments:
// Name of the dataset to use for matching. The dataset must be pre-configured and available.
//
// Returns:
// true if any pattern from the dataset is found in the input, false otherwise
//
// Example:
// ```seclang
// # Match against pre-loaded dataset
// SecRule REQUEST_URI "@pmFromDataset blocked_paths" "id:174,deny,log"
//
// # Check user agent against known bot dataset
// SecRule REQUEST_HEADERS:User-Agent "@pmFromDataset bot_signatures" "id:175,deny"
// ```
func newPMFromDataset(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments
	dataset, ok := options.Datasets[data]
	if !ok {
		return nil, fmt.Errorf("dataset %q not found", data)
	}
	// Decode into a new slice: the dataset is shared with other rules and
	// with @ipMatchFromDataset, and must not be decoded twice.
	phrases := make([]string, 0, len(dataset))
	for _, e := range dataset {
		if p := utils.TrimASCIISpace(decodeHexPhrase(e)); p != "" {
			phrases = append(phrases, p)
		}
	}
	// Add the lower-cased form of non-ASCII phrases, as @pm and @pmFromFile
	// do: the matcher folds only ASCII letters.
	phrases = pmPatterns(phrases)
	builder := ahocorasick.NewAhoCorasickBuilder(ahocorasick.Opts{
		AsciiCaseInsensitive: true,
		MatchOnlyWholeWords:  false,
		MatchKind:            ahocorasick.LeftMostLongestMatch,
		DFA:                  true,
	})

	// Key by the dataset's decoded content, not its name: the cache is shared
	// by every WAF in the process, and two WAFs can define the same name with
	// different entries (GHSA-wc2q-x24m-8c5f).
	m, _ := memoizeDo(options.Memoizer, memoizeKey("pmFromDataset", phrases...), func() (any, error) { return builder.Build(phrases), nil })

	return &pm{matcher: m.(ahocorasick.AhoCorasick), minLen: minPatternLen(phrases)}, nil
}

func init() {
	Register("pmFromDataset", newPMFromDataset)
}
