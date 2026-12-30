// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package plugintypes

import (
	"io"
	"io/fs"
)

// BodyProcessorOptions are used by BodyProcessors to provide some settings
// like a path to store temporary files.
// Implementations may ignore the options.
type BodyProcessorOptions struct {
	// Mime is the type of the body, it may contain parameters
	// like charset, boundary, etc.
	Mime string
	// StoragePath is the path where the body will be stored
	StoragePath string
	// FileMode is the mode of the file that will be created
	FileMode fs.FileMode
	// DirMode is the mode of the directory that will be created
	DirMode fs.FileMode
	// RequestBodyRecursionLimit is the maximum recursion level accepted in a body processor
	RequestBodyRecursionLimit int
	// ResponseBodyRecursionLimit is the maximum recursion level accepted in a body processor
	ResponseBodyRecursionLimit int
	// ArgumentLimit is the maximum number of arguments accepted per collection.
	// When exceeded, additional arguments are dropped and ArgumentsLimitReached is set.
	// A request body processor only needs to set ArgumentsLimitReached: the transaction
	// then also sets RequestBodyError and adds "SecArgumentsLimit exceeded" to
	// RequestBodyErrorMsg.
	ArgumentLimit int
	// UploadFileLimit is the maximum number of file parts of a multipart request
	// body that are stored. Past it, file parts are still parsed and listed but
	// not stored, and MultipartFileLimitExceeded is set. Zero means no limit.
	UploadFileLimit int
	// SaveUploadedFiles controls whether multipart file parts are written to
	// temporary files on disk (populating FILES_TMPNAMES). When false, file
	// parts are streamed without creating temporary files.
	SaveUploadedFiles bool
}

// BodyProcessor interface is used to create
// body processors for different content-types.
// They are able to read the body, force a collection.
// Hook to some variable and return data based on special
// expressions like XPATH, JQ, etc.
type BodyProcessor interface {
	ProcessRequest(reader io.Reader, variables TransactionVariables, options BodyProcessorOptions) error
	ProcessResponse(reader io.Reader, variables TransactionVariables, options BodyProcessorOptions) error
}
