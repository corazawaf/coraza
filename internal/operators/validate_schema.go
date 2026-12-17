// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.validateSchema

package operators

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"

	"github.com/kaptinlin/jsonschema"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Description:
// Validates the value of the rule's variable as JSON against a JSON Schema specification.
// Only when that value is empty does it fall back to the JSON body kept in TX
// (json_response_body from phase 4, else json_request_body from phase 2).
// Returns true if validation fails (schema violation).
//
// Numbers are compared as 64-bit floats. A number from 2^53 up that rounds to the same
// float as a number written in the schema, without being equal to it, is a violation, so
// neighbours of an enum, const or bound value cannot pass for it. multipleOf still sees
// the rounded value.
//
// Arguments:
// Path to JSON Schema file (relative to configured root filesystem).
// Only JSON Schema format (.json) is currently supported.
//
// A document with more values (members and items, at any depth) than SecArgumentsLimit
// is a violation. The limit is read when the rule is parsed, so SecArgumentsLimit must
// come before the rule.
//
// Returns:
// true if JSON validation fails (violation), false if JSON is valid or no data to validate
//
// Example:
// ```seclang
// # Validate request body against API schema
// SecRule REQUEST_BODY "@validateSchema /schemas/api-request.json" "id:197,deny,log,phase:2"
//
// # Validate response body schema
// SecRule RESPONSE_BODY "@validateSchema /schemas/api-response.json" "id:198,log,phase:4"
// ```
type validateSchema struct {
	jsonSchema *lockedSchema
	// maxValues bounds the values in a validated document.
	maxValues int
	// bigNumbers holds the schema numbers a float64 cannot tell from their neighbours.
	bigNumbers bigNumbers
}

var _ plugintypes.Operator = (*validateSchema)(nil)

// lockedSchema serializes validations: Schema.Validate writes into the schema
// (it rebuilds the patternProperties regex map), so it is not safe for concurrent use.
// The lock lives with the memoized schema, as every rule sharing it gets the same pointer.
type lockedSchema struct {
	mu     sync.Mutex
	schema *jsonschema.Schema
}

func (s *lockedSchema) validate(instance any) *jsonschema.EvaluationResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.schema.Validate(instance)
}

// NewValidateSchema creates a new validateSchema operator
func NewValidateSchema(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	schemaPath := options.Arguments
	if schemaPath == "" {
		return nil, errors.New("missing schema file path")
	}

	// Determine schema type from file extension
	ext := strings.ToLower(filepath.Ext(schemaPath))
	if ext != ".json" {
		return nil, fmt.Errorf("unsupported schema type: %s, only JSON is supported", ext)
	}

	var (
		schemaData []byte
		err        error
	)

	// Handle file from provided filesystem root
	schemaData, err = fs.ReadFile(options.Root, schemaPath)
	if err != nil {
		return nil, fmt.Errorf("reading schema from root FS: %v", err)
	}

	var own *lockedSchema
	schema, err := memoizeDo(options.Memoizer, memoizeKey("validateSchema", string(schemaData)), func() (any, error) {
		s, fetched, err := compileSchema(schemaData)
		if err != nil {
			return nil, err
		}
		if fetched {
			// A schema that loaded a URL depends on more than the file: keep it out of the shared cache.
			own = &lockedSchema{schema: s}
			return (*lockedSchema)(nil), nil
		}
		return &lockedSchema{schema: s}, nil
	})
	if err != nil {
		return nil, err
	}
	compiled, _ := schema.(*lockedSchema)
	if compiled == nil {
		compiled = own
	}
	if compiled == nil {
		// An earlier operator marked this file as fetching documents: build our own copy.
		s, _, err := compileSchema(schemaData)
		if err != nil {
			return nil, err
		}
		compiled = &lockedSchema{schema: s}
	}

	// The schema library is super-linear in the width of a document, so the
	// values are bounded by SecArgumentsLimit when the parser provides it.
	maxValues := maxSchemaValues
	if options.ArgumentLimit > 0 {
		maxValues = options.ArgumentLimit
	}

	return &validateSchema{
		jsonSchema: compiled,
		maxValues:  maxValues,
		bigNumbers: collectBigNumbers(schemaData),
	}, nil
}

// compileSchema compiles the schema and reports whether a $ref made it load a document from a URL.
func compileSchema(schemaData []byte) (*jsonschema.Schema, bool, error) {
	// Preliminarily validate that the schema is valid JSON
	var jsonSchema any
	if err := json.Unmarshal(schemaData, &jsonSchema); err != nil {
		return nil, false, fmt.Errorf("validating schema as JSON: %v", err)
	}

	if err := rejectOlderDraftKeywords(jsonSchema); err != nil {
		return nil, false, err
	}

	// Compile JSON Schema at creation time
	compiler := jsonschema.NewCompiler()
	fetched := false
	for scheme, load := range compiler.Loaders {
		load := load
		compiler.Loaders[scheme] = func(url string) (io.ReadCloser, error) {
			fetched = true
			return load(url)
		}
	}
	schema, err := compiler.Compile(schemaData)
	if err != nil {
		return nil, false, fmt.Errorf("compiling JSON schema: %v", err)
	}
	// Compile does not report a $ref without a target, which would then be skipped silently.
	// A ref that loaded over the network is excused: it may be only transiently unreachable,
	// and failing the whole operator for that would be worse than validating without it.
	if !fetched {
		if unresolved := schema.GetUnresolvedReferenceURIs(); len(unresolved) > 0 {
			return nil, false, fmt.Errorf("JSON schema has unresolved references: %v", unresolved)
		}
	}
	return schema, fetched, nil
}

// olderDraftKeywords are keywords of earlier drafts that the 2020-12 compiler drops
// without an error, which would leave part of the schema unenforced.
var olderDraftKeywords = map[string]string{
	"definitions":      `use "$defs" (and "#/$defs/..." in "$ref")`,
	"dependencies":     `use "dependentRequired" or "dependentSchemas"`,
	"$recursiveRef":    `use "$ref"`,
	"$recursiveAnchor": `use "$ref"`,
	"divisibleBy":      `use "multipleOf"`,
	"disallow":         `use "not"`,
	"extends":          `use "allOf"`,
}

// Keywords whose value is a schema, a list of schemas or a map of schemas.
var (
	schemaKeywords     = []string{"items", "additionalProperties", "contains", "not", "if", "then", "else", "propertyNames", "unevaluatedItems", "unevaluatedProperties", "contentSchema"}
	schemaListKeywords = []string{"allOf", "anyOf", "oneOf", "prefixItems"}
	schemaMapKeywords  = []string{"properties", "patternProperties", "$defs", "dependentSchemas"}
)

// rejectOlderDraftKeywords returns an error if a schema (or a subschema) uses a
// keyword of an earlier draft. Property names and instance values are not inspected.
func rejectOlderDraftKeywords(v any) error {
	schema, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for kw, hint := range olderDraftKeywords {
		if _, found := schema[kw]; found {
			return fmt.Errorf("unsupported JSON Schema keyword %q (schemas are read as draft 2020-12): %s", kw, hint)
		}
	}
	for _, kw := range schemaKeywords {
		if err := rejectOlderDraftKeywords(schema[kw]); err != nil {
			return err
		}
	}
	for _, kw := range schemaListKeywords {
		if list, ok := schema[kw].([]any); ok {
			for _, sub := range list {
				if err := rejectOlderDraftKeywords(sub); err != nil {
					return err
				}
			}
		}
	}
	for _, kw := range schemaMapKeywords {
		if m, ok := schema[kw].(map[string]any); ok {
			for _, sub := range m {
				if err := rejectOlderDraftKeywords(sub); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (o *validateSchema) Evaluate(tx plugintypes.TransactionState, data string) bool {
	// The variable the rule inspects is what gets validated; the JSON bodies kept
	// in TX are only a fallback when that value is empty.
	if data != "" {
		return !o.isValidJSON(tx, data)
	}

	// If we're validating a request/response body, try to get data from the TX variable
	var bodyData string

	// Check TX variable for stored raw data from body processors
	if tx != nil {
		txVar := tx.Variables().TX()
		currentPhase := tx.LastPhase()

		// If we're in the response phase, check for response body data first
		if currentPhase >= types.PhaseResponseBody {
			// Try JSON response data, but only if we're in the appropriate phase
			// Response bodies are available starting from phase 4 (PhaseResponseBody)
			jsonRespData := txVar.Get("json_response_body")
			if len(jsonRespData) > 0 && jsonRespData[0] != "" {
				bodyData = jsonRespData[0]
			}
		}

		// If we are in the request phase or later, check for request body data
		if bodyData == "" && currentPhase >= types.PhaseRequestBody {
			// Request bodies are available starting from phase 2 (PhaseRequestBody)
			jsonReqData := txVar.Get("json_request_body")
			if len(jsonReqData) > 0 && jsonReqData[0] != "" {
				bodyData = jsonReqData[0]
			}
		}

		// If we found data in TX, validate it
		if bodyData != "" {
			// Return true if validation fails (violation)
			return !o.validBody(tx, bodyData)
		}
	}

	// If no variable data found or used, try the provided data string
	if data == "" {
		return false
	}

	return !o.isValidJSON(tx, data)
}

// operatorCacher is implemented by transactions that let operators keep a result
// until the transaction is closed.
type operatorCacher interface {
	OperatorCache() map[any]any
}

type bodyVerdict struct {
	body  string
	valid bool
}

// validBody validates the transaction's JSON body. The body is the same for every
// value of the target, so the verdict is computed once per body and kept.
func (o *validateSchema) validBody(tx plugintypes.TransactionState, body string) bool {
	c, ok := tx.(operatorCacher)
	if !ok {
		return o.isValidJSON(tx, body)
	}
	cache := c.OperatorCache()
	if v, ok := cache[o].(bodyVerdict); ok && v.body == body {
		return v.valid
	}
	valid := o.isValidJSON(tx, body)
	cache[o] = bodyVerdict{body: body, valid: valid}
	return valid
}

// isValidJSON performs comprehensive JSON Schema validation. tx may be nil.
func (o *validateSchema) isValidJSON(tx plugintypes.TransactionState, data string) bool {
	// Return true for basic validity if no schema validator is available
	if o.jsonSchema == nil {
		return true
	}

	// Check basic JSON syntax
	js, ok := o.bigNumbers.decodeExact(data)
	if !ok {
		return false
	}

	// Refuse documents too wide to validate in bounded time and memory.
	if tooManyValues(js, o.maxValues) {
		if tx != nil {
			tx.DebugLogger().Debug().Int("limit", o.maxValues).
				Msg("@validateSchema refused a document with more values than the limit")
		}
		return false
	}

	// js keeps only the last member of a repeated name; the application may read another one.
	if hasDuplicateNames(data) {
		return false
	}

	// Use the compiled schema validator
	result := o.jsonSchema.validate(js)
	return result == nil || result.IsValid()
}

// hasDuplicateNames reports whether any object in the valid JSON text repeats a member name.
// Names are compared decoded, as json.Unmarshal does.
func hasDuplicateNames(data string) bool {
	dec := json.NewDecoder(strings.NewReader(data))
	// one set of names per open object, nil for an array
	var open []map[string]struct{}
	nameNext := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if name, ok := tok.(string); ok && nameNext {
			names := open[len(open)-1]
			if _, seen := names[name]; seen {
				return true
			}
			names[name] = struct{}{}
			nameNext = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			open = append(open, map[string]struct{}{})
		case json.Delim('['):
			open = append(open, nil)
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		}
		nameNext = len(open) > 0 && open[len(open)-1] != nil
	}
}

func init() {
	Register("validateSchema", NewValidateSchema)
}
