// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package types

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// AuditEngineStatus represents the functionality
// of the audit engine.
type AuditEngineStatus int

const (
	// AuditEngineOn will audit each auditable event
	AuditEngineOn AuditEngineStatus = iota
	// AuditEngineOff will not audit any event
	AuditEngineOff AuditEngineStatus = iota
	// AuditEngineRelevantOnly will audit only relevant events
	AuditEngineRelevantOnly AuditEngineStatus = iota
)

// ParseAuditEngineStatus parses the audit engine status
func ParseAuditEngineStatus(as string) (AuditEngineStatus, error) {
	switch strings.ToLower(as) {
	case "on":
		return AuditEngineOn, nil
	case "off":
		return AuditEngineOff, nil
	case "relevantonly":
		return AuditEngineRelevantOnly, nil
	}
	return -1, fmt.Errorf("invalid audit engine status: %s", as)
}

// RuleEngineStatus represents the functionality
// of the rule engine.
type RuleEngineStatus int

const (
	// RuleEngineOn will process each rule and may generate
	// disruptive actions
	RuleEngineOn RuleEngineStatus = iota
	// RuleEngineDetectionOnly will process each rule but won't
	// generate disruptive actions
	RuleEngineDetectionOnly RuleEngineStatus = iota
	// RuleEngineOff will not process any rule
	RuleEngineOff RuleEngineStatus = iota
)

// ParseRuleEngineStatus parses the rule engine status
func ParseRuleEngineStatus(re string) (RuleEngineStatus, error) {
	switch strings.ToLower(re) {
	case "on":
		return RuleEngineOn, nil
	case "detectiononly":
		return RuleEngineDetectionOnly, nil
	case "off":
		return RuleEngineOff, nil
	}
	return -1, fmt.Errorf("invalid rule engine status: %q", re)
}

// String returns the string representation of the
// rule engine status
func (re RuleEngineStatus) String() string {
	switch re {
	case RuleEngineOn:
		return "On"
	case RuleEngineDetectionOnly:
		return "DetectionOnly"
	case RuleEngineOff:
		return "Off"
	}
	return "unknown"
}

// UploadKeepFilesStatus represents the status of the upload keep files directive.
type UploadKeepFilesStatus int

const (
	// UploadKeepFilesOff will delete all uploaded files after transaction (default)
	UploadKeepFilesOff UploadKeepFilesStatus = iota
	// UploadKeepFilesOn will keep all uploaded files after transaction
	UploadKeepFilesOn
	// UploadKeepFilesRelevantOnly will keep uploaded files only if a log-relevant rule matched
	// (that is, a matched rule with logging enabled, excluding rules marked with nolog).
	UploadKeepFilesRelevantOnly
)

// ParseUploadKeepFilesStatus parses the upload keep files status
func ParseUploadKeepFilesStatus(s string) (UploadKeepFilesStatus, error) {
	switch strings.ToLower(s) {
	case "on":
		return UploadKeepFilesOn, nil
	case "off":
		return UploadKeepFilesOff, nil
	case "relevantonly":
		return UploadKeepFilesRelevantOnly, nil
	}
	return -1, fmt.Errorf("invalid upload keep files status: %q", s)
}

// BodyLimitAction represents the action to take when
// the body size exceeds the configured limit.
type BodyLimitAction int

const (
	// BodyLimitActionProcessPartial will process the body
	// up to the limit and then ignores the remaining body bytes
	BodyLimitActionProcessPartial BodyLimitAction = 0
	// BodyLimitActionReject will reject the connection in case
	// the body size exceeds the configured limit
	BodyLimitActionReject BodyLimitAction = 1
)

type AuditLogPart byte

const (
	// AuditLogPartHeader is the audit log header part (mandatory)
	AuditLogPartHeader AuditLogPart = 'A'
	// AuditLogPartRequestHeaders is the request headers part
	AuditLogPartRequestHeaders AuditLogPart = 'B'
	// AuditLogPartRequestBody is the request body part
	AuditLogPartRequestBody AuditLogPart = 'C'
	// AuditLogPartIntermediaryResponseHeaders is the intermediary response headers part
	AuditLogPartIntermediaryResponseHeaders AuditLogPart = 'D'
	// AuditLogPartIntermediaryResponseBody is the intermediary response body part
	AuditLogPartIntermediaryResponseBody AuditLogPart = 'E'
	// AuditLogPartResponseHeaders is the final response headers part
	AuditLogPartResponseHeaders AuditLogPart = 'F'
	// AuditLogPartResponseBody is the final response body part
	AuditLogPartResponseBody AuditLogPart = 'G'
	// AuditLogPartAuditLogTrailer is the audit log trailer part
	AuditLogPartAuditLogTrailer AuditLogPart = 'H'
	// AuditLogPartRequestBodyAlternative is the request body replaced part
	AuditLogPartRequestBodyAlternative AuditLogPart = 'I'
	// AuditLogPartUploadedFiles is the uploaded files part
	AuditLogPartUploadedFiles AuditLogPart = 'J'
	// AuditLogPartRulesMatched is the matched rules part
	AuditLogPartRulesMatched AuditLogPart = 'K'
	// AuditLogPartEndMarker is the final boundary, signifies the end of the entry (mandatory)
	AuditLogPartEndMarker AuditLogPart = 'Z'
)

// AuditLogParts represents the parts of the audit log
// A: Audit log header (mandatory).
// B: Request headers.
// C: Request body
// D: Reserved for intermediary response headers; not implemented yet.
// E: Intermediary response body (not implemented yet).
// F: Final response headers
// G: Reserved for the actual response body; not implemented yet.
// H: Audit log trailer.
// I: This part is a replacement for part C.
// J: This part contains information about the files uploaded using multipart/form-data encoding.
// K: This part contains a full list of every rule that matched (one per line)
// Z: Final boundary, signifies the end of the entry (mandatory).
type AuditLogParts []AuditLogPart

// orderedAuditLogParts defines the canonical order for audit log parts (BCDEFGHIJK)
var orderedAuditLogParts = []AuditLogPart{
	AuditLogPartRequestHeaders,              // B
	AuditLogPartRequestBody,                 // C
	AuditLogPartIntermediaryResponseHeaders, // D
	AuditLogPartIntermediaryResponseBody,    // E
	AuditLogPartResponseHeaders,             // F
	AuditLogPartResponseBody,                // G
	AuditLogPartAuditLogTrailer,             // H
	AuditLogPartRequestBodyAlternative,      // I
	AuditLogPartUploadedFiles,               // J
	AuditLogPartRulesMatched,                // K
}

// ParseAuditLogParts parses the audit log parts
func ParseAuditLogParts(opts string) (AuditLogParts, error) {
	if !strings.HasPrefix(opts, "A") {
		return nil, errors.New("audit log parts is required to start with A")
	}

	if !strings.HasSuffix(opts, "Z") {
		return nil, errors.New("audit log parts is required to end with Z")
	}

	// Validate the middle parts (everything between A and Z)
	middleParts := opts[1 : len(opts)-1]
	// Compare bytes: converting a multi-byte rune to AuditLogPart would keep only its low byte
	for i := 0; i < len(middleParts); i++ {
		if !slices.Contains(orderedAuditLogParts, AuditLogPart(middleParts[i])) {
			return AuditLogParts(""), fmt.Errorf("invalid audit log parts %q", opts)
		}
	}
	// Return all parts including A and Z
	return AuditLogParts(opts), nil
}

// ApplyAuditLogParts applies audit log parts modifications to the base parts.
// It supports adding parts with '+' prefix (e.g., "+E") or removing parts with '-' prefix (e.g., "-E").
// For absolute values (e.g., "ABCDEFZ"), use ParseAuditLogParts instead.
// Parts 'A' and 'Z' cannot be added or removed this way. Whichever of them the
// base contains is kept in the result, 'A' first and 'Z' last; the remaining
// parts are returned in canonical order (BCDEFGHIJK).
func ApplyAuditLogParts(base AuditLogParts, modification string) (AuditLogParts, error) {
	if len(modification) == 0 {
		return nil, errors.New("modification string cannot be empty")
	}

	// Check if this is a modification (starts with + or -)
	if modification[0] != '+' && modification[0] != '-' {
		// This is an absolute value, parse it directly
		return ParseAuditLogParts(modification)
	}

	isAddition := modification[0] == '+'
	partsToModify := modification[1:]

	// Validate all parts to modify
	for _, p := range partsToModify {
		// Parts A and Z are mandatory and cannot be added or removed
		if p == 'A' || p == 'Z' {
			return nil, fmt.Errorf("audit log parts A and Z are mandatory and cannot be modified")
		}
		if !slices.Contains(orderedAuditLogParts, AuditLogPart(p)) {
			return nil, fmt.Errorf("invalid audit log part %q", p)
		}
	}

	// Create a map of current parts for efficient lookup
	partsMap := make(map[AuditLogPart]struct{})
	for _, p := range base {
		partsMap[p] = struct{}{}
	}

	if isAddition {
		// Add new parts
		for _, p := range partsToModify {
			partsMap[AuditLogPart(p)] = struct{}{}
		}
	} else {
		// Remove parts
		for _, p := range partsToModify {
			delete(partsMap, AuditLogPart(p))
		}
	}

	// Convert map back to slice, maintaining the canonical order. A and Z are
	// not in orderedAuditLogParts, so they are kept from the base explicitly:
	// A first and Z last, as ParseAuditLogParts requires.
	result := make([]AuditLogPart, 0, len(partsMap))
	if _, ok := partsMap[AuditLogPartHeader]; ok {
		result = append(result, AuditLogPartHeader)
	}
	for _, part := range orderedAuditLogParts {
		if _, ok := partsMap[part]; ok {
			result = append(result, part)
		}
	}
	if _, ok := partsMap[AuditLogPartEndMarker]; ok {
		result = append(result, AuditLogPartEndMarker)
	}

	return AuditLogParts(result), nil
}

// Interruption is used to notify the Coraza implementation
// that the transaction must be disrupted, for example:
//
//	if it := tx.Interruption; it != nil {
//		return show403()
//	}
type Interruption struct {
	// Rule that caused the interruption
	RuleID int

	// drop, deny, redirect
	Action string

	// Force this status code
	Status int

	// Parameters used by proxy and redirect
	Data string
}

// BodyBufferOptions is used to feed a coraza.BodyBuffer with parameters
type BodyBufferOptions struct {
	// TmpPath is the path to store temporary files
	TmpPath string
	// MemoryLimit is the maximum amount of data to be stored in memory
	// Once the limit is reached, the file will be stored on disk
	MemoryLimit int64
	// Limit is the overall maximum amount of memory to be buffered
	Limit int64
}
