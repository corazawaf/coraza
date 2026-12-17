// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"io"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/collections"
	urlutil "github.com/corazawaf/coraza/v3/internal/url"
)

type urlencodedBodyProcessor struct {
}

func (*urlencodedBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	buf := new(strings.Builder)
	if _, err := io.Copy(buf, reader); err != nil {
		return err
	}

	pairs, truncated := urlutil.ParseQueryOrdered(buf.String(), '&', options.ArgumentLimit)
	argsCol := v.ArgsPost()
	// Add, not Set: ARGS_POST folds key case, so "user" and "User" share an
	// entry and a Set would discard the other's values.
	for _, kv := range pairs {
		argsCol.Add(kv.Key, kv.Value)
		addPHPAlias(argsCol, kv.Key, kv.Value)
	}
	if truncated {
		v.ArgumentsLimitReached().(*collections.Single).Set("1")
	}
	return nil
}

// addPHPAlias also files the pair under the name a PHP backend would use.
func addPHPAlias(col collection.Map, key, value string) {
	if alias := urlutil.PHPName(key); alias != "" && alias != key {
		if ac, ok := col.(interface{ AddAlias(key, value string) }); ok {
			ac.AddAlias(alias, value)
		}
	}
}

func (*urlencodedBodyProcessor) ProcessResponse(reader io.Reader, v plugintypes.TransactionVariables, options plugintypes.BodyProcessorOptions) error {
	return nil
}

var (
	_ plugintypes.BodyProcessor = &urlencodedBodyProcessor{}
)

func init() {
	RegisterBodyProcessor("urlencoded", func() plugintypes.BodyProcessor {
		return &urlencodedBodyProcessor{}
	})
}
