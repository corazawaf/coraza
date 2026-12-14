// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.validateSchema

package operators

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"

	"github.com/kaptinlin/jsonschema"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// Description:
// Validates JSON request or response bodies against a JSON Schema specification.
// Automatically retrieves JSON data from TX variables (json_request_body or json_response_body)
// based on the current phase. Returns true if validation fails (schema violation).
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

	schema, err := memoizeDo(options.Memoizer, memoizeKey("validateSchema", string(schemaData)), func() (any, error) {
		// Preliminarily validate that the schema is valid JSON
		var jsonSchema any
		if err := json.Unmarshal(schemaData, &jsonSchema); err != nil {
			return nil, fmt.Errorf("validating schema as JSON: %v", err)
		}

		// Compile JSON Schema at creation time
		compiler := jsonschema.NewCompiler()
		schema, err := compiler.Compile(schemaData)
		if err != nil {
			return nil, fmt.Errorf("compiling JSON schema: %v", err)
		}
		// Compile does not report a $ref without a target, which would then be skipped silently
		if unresolved := schema.GetUnresolvedReferenceURIs(); len(unresolved) > 0 {
			return nil, fmt.Errorf("JSON schema has unresolved references: %v", unresolved)
		}
		return &lockedSchema{schema: schema}, nil
	})
	if err != nil {
		return nil, err
	}

	// The schema library is super-linear in the width of a document, so the
	// values are bounded by SecArgumentsLimit when the parser provides it.
	maxValues := maxSchemaValues
	if options.ArgumentLimit > 0 {
		maxValues = options.ArgumentLimit
	}

	return &validateSchema{
		jsonSchema: schema.(*lockedSchema),
		maxValues:  maxValues,
	}, nil
}

func (o *validateSchema) Evaluate(tx plugintypes.TransactionState, data string) bool {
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
	var js any
	if err := json.Unmarshal([]byte(data), &js); err != nil {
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
