// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:generate go run generator/main.go

package seclang

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/auditlog"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/environment"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
	"github.com/corazawaf/coraza/v3/types"
)

// DirectiveOptions contains the parsed options for a directive. It is mutable and propagated
// across multiple directives, to support collecting the options for audit logs for example.
// TODO(anuraaga): Propagation of config probably should be separated from a directive's options.
type DirectiveOptions struct {
	WAF      *corazawaf.WAF
	Raw      string
	Opts     string
	Path     []string
	Datasets map[string][]string

	// Parser is configuration of the parser, populated by multiple directives and consumed by
	// directives that parse.
	Parser ParserConfig
}

type directive = func(options *DirectiveOptions) error

// Description: Include and evaluate a file or file pattern.
// Syntax: Include [PATH_TO_CONF_FILES]
// ---
// Include loads a file or a list of files from the filesystem using golang Glob syntax.
//
// Example:
// ```seclang
// Include /path/coreruleset/rules/*.conf
// ```
//
// Quoting [Glob documentation](https://pkg.go.dev/path/filepath#Glob):
// > The syntax of patterns is the same as in Match. The pattern may describe hierarchical
// > names such as /usr/*/bin/ed (assuming the Separator is ‘/’).
// > Glob ignores file system errors such as I/O errors reading directories. The only possible returned error is ErrBadPattern, when pattern is malformed.
func directiveInclude(_ *DirectiveOptions) error {
	return errors.New("not implemented")
}

var _ directive = directiveInclude

var errEmptyOptions = errors.New("expected options")

// Description: Appends component signature to the Coraza signature.
// Syntax: SecComponentSignature "COMPONENT_NAME/X.Y.Z (COMMENT)"
// ---
// Appends component signature to the Coraza signature.
//
// Example:
// ```seclang
// SecComponentSignature "OWASP_CRS/4.18.0"
// ```
func directiveSecComponentSignature(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}
	options.WAF.ComponentNames = append(options.WAF.ComponentNames, options.Opts)
	return nil
}

// Description: Adds a fixed rule marker that can be used as a target in a `skipAfter` action.
// A `SecMarker` directive essentially creates a rule that does nothing and whose only purpose
// is to carry the given ID.
// Syntax: SecMarker [ID|TEXT]
// ---
// The value can be either a number or a text string. The SecMarker directive is available to
// allow you to choose the best way to implement a skip-over. Here is an example used from the
// Core Rule Set:
//
// ```seclang
//
//	SecMarker BEGIN_HOST_CHECK
//
//	SecRule &REQUEST_HEADERS:Host "@eq 0" \
//		"id:'960008',skipAfter:END_HOST_CHECK,phase:2,rev:'2.1.1',\
//		t:none,block,msg:'Request Missing a Host Header',\
//		tag:'PROTOCOL_VIOLATION/MISSING_HEADER_HOST',tag:'WASCTC/WASC-21',\
//		tag:'OWASP_TOP_10/A7',tag:'PCI/6.5.10',\
//		severity:'5',setvar:'tx.msg=%{rule.msg}',setvar:tx.anomaly_score=+%{tx.notice_anomaly_score},\
//		setvar:tx.protocol_violation_score=+%{tx.notice_anomaly_score},\
//		setvar:tx.%{rule.id}-PROTOCOL_VIOLATION/MISSING_HEADER-%{matched_var_name}=%{matched_var}"
//	SecRule REQUEST_HEADERS:Host "^$" \
//		"id:'960009',phase:2,rev:'2.1.1',t:none,block,msg:'Request Missing a Host Header',\
//		tag:'PROTOCOL_VIOLATION/MISSING_HEADER_HOST',tag:'WASCTC/WASC-21',\
//		tag:'OWASP_TOP_10/A7',tag:'PCI/6.5.10',severity:'5',\
//		setvar:'tx.msg=%{rule.msg}',setvar:tx.anomaly_score=+%{tx.notice_anomaly_score},\
//		setvar:tx.protocol_violation_score=+%{tx.notice_anomaly_score},\
//		setvar:tx.%{rule.id}-PROTOCOL_VIOLATION/MISSING_HEADER-%{matched_var_name}=%{matched_var}"
//
//	SecMarker END_HOST_CHECK
//
// ```
func directiveSecMarker(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	rule := corazawaf.NewRule()
	rule.Raw_ = fmt.Sprintf("SecMarker %s", options.Opts)
	// skipAfter resolves \" in its target, so the marker name must too.
	rule.SecMark_ = utils.UnescapeQuotedString(options.Opts)
	rule.ID_ = 0
	rule.LogID_ = "0"
	rule.Phase_ = 0
	rule.Line_ = options.Parser.LastLine
	rule.File_ = options.Parser.ConfigFile
	if err := options.WAF.Rules.Add(rule); err != nil {
		return err
	}
	// A marker ends a pending chain, so it also ends a dropped one.
	options.Parser.skipChainLinks = false
	options.WAF.Logger.Debug().Msg("Added secmark rule")
	return nil
}

// Description: Unconditionally processes the action list it receives as the first and only parameter.
// Syntax: SecAction "action1,action2,action3,..."
// ----
// This directive is commonly used to set variables and initialize persistent collections using the
// `initcol` action. The syntax of the parameter is identical to that of the third parameter of `SecRule`.
//
// Example:
// ```seclang
// SecAction "id:100,nolog,phase:1,initcol:RESOURCE=%{REQUEST_FILENAME}"
// ```
func directiveSecAction(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	if skip, err := skipBrokenChainLink(options, false); skip || err != nil {
		return err
	}

	rule, err := ParseRule(RuleOptions{
		WithOperator: false,
		WAF:          options.WAF,
		ParserConfig: options.Parser,
		Raw:          options.Raw,
		Directive:    "SecAction",
		Data:         options.Opts,
	})
	if err != nil {
		return err
	}
	if err := options.WAF.Rules.Add(rule); err != nil {
		return err
	}
	options.WAF.Logger.Debug().
		Str("actions", options.Opts).
		Msg("Added SecAction")
	return nil
}

// Description: Creates a rule that will analyze the selected variables using
// the selected operator.
// Syntax: SecRule VARIABLES OPERATOR [ACTIONS]
// ---
// Every rule must provide one or more variables along with the operator that should
// be used to inspect them. If no actions are provided, the default list will be used.
// (There is always a default list, even if one was not explicitly set with `SecDefaultAction`.)
// If there are actions specified in a rule, they will be merged with the default list
// to form the final actions that will be used. (The actions in the rule will overwrite
// those in the default list.) Refer to `SecDefaultAction` for more information.
//
// Example:
// ```seclang
// SecRule ARGS "@rx attack" "phase:1,log,deny,id:1"
// ```
func directiveSecRule(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	if skip, err := skipBrokenChainLink(options, true); skip || err != nil {
		return err
	}

	rule, err := ParseRule(RuleOptions{
		WithOperator: true,
		WAF:          options.WAF,
		ParserConfig: options.Parser,
		Raw:          options.Raw,
		Directive:    "SecRule",
		Data:         options.Opts,
		Datasets:     options.Datasets,
	})
	if err == nil {
		err = options.WAF.Rules.Add(rule)
	}
	if err != nil {
		if !options.Parser.IgnoreRuleCompilationErrors {
			return err
		}
		// A chain is loaded whole or not at all: drop the links already read
		// and skip the ones still to come, so they are neither loaded as rules
		// of their own nor attached to the next rule.
		options.WAF.Rules.DiscardPendingChain()
		options.Parser.skipChainLinks = declaresChain(options.Opts, true)
		options.WAF.Logger.Debug().
			Str("rule_id", options.Opts).
			Err(err).
			Msg("Ignoring rule compilation error")
	}
	return nil
}

// skipBrokenChainLink reports whether the directive being read is a link of a
// chain that was dropped because one of its links failed to compile while
// SecIgnoreRuleCompilationErrors is On. Skipping goes on until a link that does
// not declare chain. If SecIgnoreRuleCompilationErrors was turned Off in the
// meantime, the link is reported as an error instead of being skipped silently.
func skipBrokenChainLink(options *DirectiveOptions, withOperator bool) (bool, error) {
	if !options.Parser.skipChainLinks {
		return false, nil
	}
	if !options.Parser.IgnoreRuleCompilationErrors {
		options.Parser.skipChainLinks = false
		return false, errors.New("rule is a link of a chain dropped for an ignored compilation error")
	}
	options.Parser.skipChainLinks = declaresChain(options.Opts, withOperator)
	options.WAF.Logger.Debug().
		Str("rule", options.Opts).
		Msg("Ignoring link of a chain dropped for a rule compilation error")
	return true, nil
}

// Description: Configures whether response bodies are to be buffered.
// Syntax: SecResponseBodyAccess On|Off
// Default: Off
// ---
// This directive is required if you plan to inspect HTML responses and implement
// response blocking. Possible values are:
// - On: buffer response bodies (but only if the response MIME type matches the list
// configured with `SecResponseBodyMimeType`).
// - Off: do not buffer response bodies.
//
// Example:
// ```seclang
// SecResponseBodyAccess On
// ```
func directiveSecResponseBodyAccess(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	b, err := parseBoolean(options.Opts)
	if err != nil {
		return err
	}
	options.WAF.ResponseBodyAccess = b
	return nil
}

// Description: Configures the maximum request body size Coraza will accept for buffering.
// Default: 134217728 (128 Mib)
// Syntax: SecRequestBodyLimit [LIMIT_IN_BYTES]
// ---
// Depends on `SecRequestBodyLimitAction`
// - Reject: Anything over this limit will be rejected with status code 413 (Request Entity Too Large).
// - ProcessPartial: The first N bytes of the request body will be processed.
// There is a hard limit of 1 GiB.
//
// Example:
// ```seclang
// SecRequestBodyLimit 134217728
// ```
func directiveSecRequestBodyLimit(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	limit, err := strconv.ParseInt(options.Opts, 10, 64)
	if err != nil {
		return err
	}
	options.WAF.RequestBodyLimit = limit
	return nil
}

// Description: Configures whether request bodies will be buffered and processed by Coraza.
// Syntax: SecRequestBodyAccess On|Off
// Default: Off
// ---
// This directive is required if you want to inspect the data transported request bodies
// (e.g., POST parameters). Request buffering is also required in order to make reliable
// blocking possible. The possible values are:
// - On: buffer request bodies
// - Off: do not buffer request bodies
//
// Example:
// ```seclang
// SecRequestBodyAccess On
// ```
func directiveSecRequestBodyAccess(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	b, err := parseBoolean(options.Opts)
	if err != nil {
		return err
	}
	options.WAF.RequestBodyAccess = b
	return nil
}

// Description: Configures the maximum nesting depth Coraza will accept in a JSON or XML request body.
// Default: 1024
// Syntax: SecRequestBodyJsonDepthLimit [LIMIT]
// ---
// Anything over the limit will generate a REQBODY_ERROR in the JSON and XML body processors.
// For XML the depth is the number of elements open at once.
//
// Example:
// ```seclang
// SecRequestBodyJsonDepthLimit 1024
// ```
func directiveSecRequestBodyJsonDepthLimit(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	limit, err := strconv.Atoi(options.Opts)
	if err != nil {
		return err
	}

	if limit <= 0 {
		return errors.New("limit must be a positive integer")
	}

	options.WAF.RequestBodyJsonDepthLimit = limit
	return nil
}

// Description: Configures the maximum JSON recursion depth limit Coraza will accept
// in response bodies.
// Default: 1024
// Syntax: SecResponseBodyJsonDepthLimit [LIMIT]
// ---
// Anything over the limit will generate a RES_BODY_ERROR in the JSON body processor.
// Requires `SecResponseBodyAccess On` to have any effect.
//
// Example:
// ```seclang
// SecResponseBodyJsonDepthLimit 1024
// ```
func directiveSecResponseBodyJsonDepthLimit(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	limit, err := strconv.Atoi(options.Opts)
	if err != nil {
		return err
	}

	if limit <= 0 {
		return errors.New("limit must be a positive integer")
	}

	options.WAF.ResponseBodyJsonDepthLimit = limit
	return nil
}

// Description: Configures the rules engine.
// Syntax: SecRuleEngine On|Off|DetectionOnly
// Default: Off
// ---
// The possible values are:
// - On: process rules
// - Off: do not process rules
// - DetectionOnly: process rules but never executes any disruptive actions
// (block, deny, drop, allow, proxy and redirect)
//
// Example:
// ```seclang
// SecRuleEngine DetectionOnly
// ```
func directiveSecRuleEngine(options *DirectiveOptions) error {
	engine, err := types.ParseRuleEngineStatus(options.Opts)
	options.WAF.RuleEngine = engine
	return err
}

// Description: Shared handler for ModSecurity directives that Coraza parses and discards, so
// existing configurations continue to load.
// Syntax: SecTmpDir /path/to/dir
// ---
// **Note:** This handler backs `SecArgumentSeparator`, `SecCookieFormat`,
// `SecRulePerfTime`, `SecUnicodeMap` and `SecTmpDir`. All are accepted and ignored.
//
// Example:
// ```seclang
// SecTmpDir /tmp
// ```
func directiveUnsupported(options *DirectiveOptions) error {
	return nil
}

// Description: Accepts and ignores a script rule. It is refused when it is part of a rule chain,
// because dropping the link would join the rules around it to the wrong chain.
// Syntax: SecRuleScript /path/to/script.lua [ACTIONS]
// ---
// Example:
// ```seclang
// SecRuleScript "/path/to/script.lua" "id:1,phase:1,pass"
// ```
func directiveSecRuleScript(options *DirectiveOptions) error {
	// Opts lost the quotes around the line, so the arguments are read from the raw line.
	args := options.Opts
	if options.Raw != "" {
		_, args, _ = strings.Cut(options.Raw, " ")
	}
	args = strings.TrimSpace(args)
	var actions string
	if _, rest, err := cutQuotedString(args); err == nil {
		actions = rest
	} else {
		_, actions, _ = strings.Cut(args, " ")
	}
	// The actions are not used, so an action list that fails to parse is not reported.
	acts, _ := parseActions(nil, utils.MaybeRemoveQuotes(strings.TrimSpace(actions)))
	for _, a := range acts {
		if a.Key == "chain" {
			return errors.New("SecRuleScript cannot start a rule chain")
		}
	}
	if getLastRuleExpectingChain(options.WAF) != nil {
		return errors.New("SecRuleScript cannot be a link of a rule chain")
	}
	return nil
}

// Description: Sets an identifier for the web application being protected. The value is written
// to the audit log trailer (part H); it is not available to rules.
// Syntax: SecWebAppID "NAME"
// ---
// Example:
// ```seclang
// SecWebAppID "my_application"
// ```
func directiveSecWebAppID(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.WebAppID = options.Opts
	return nil
}

// Description: Would set the server signature. Surrounding quotes, if present, are removed.
// Syntax: SecServerSignature "SIGNATURE"
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect. The engine does not write a Server response header.
//
// Example:
// ```seclang
// SecServerSignature "Apache/2.2.15"
// ```
func directiveSecServerSignature(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.ServerSignature = utils.MaybeRemoveQuotes(options.Opts)
	return nil
}

// Description: Removes the matching rules from the current configuration context.
// Syntax: SecRuleRemoveByTag [TAG]
// ---
// Permanently removes all rules carrying the given tag from the WAF configuration at
// parse time. The removal applies to all transactions, check the per-transaction run time
// `ctl:ruleRemoveByTag` action for more granular control when disabling rules.
//
// Matching is by case-sensitive string equality.
//
// Note: This directive operates on the rules already loaded at the point it is parsed,
// so it must appear AFTER any directive that loads the rules to be removed.
// Placing it before has no effect because those rules do not yet exist in the configuration.
//
// Example:
// ```seclang
// SecRule REQUEST_URI "@rx attack" "id:1000,phase:1,log,deny,tag:my-tag"
// SecRuleRemoveByTag my-tag
// ```
//
// Note: OWASP CRS has a list of supported tags https://coreruleset.org/docs/rules/metadata/
func directiveSecRuleRemoveByTag(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.Rules.DeleteByTag(options.Opts)
	return nil
}

// Description: Removes the matching rules from the current configuration context.
// Syntax: SecRuleRemoveByMsg MESSAGE
// ---
// Permanently removes all rules with the given message from the WAF configuration at
// parse time. The removal applies to all transactions, check the per-transaction run time
// `ctl:ruleRemoveByMsg` action for more granular control when disabling rules.
//
// Matching is by case-sensitive string equality.
//
// Note: This directive operates on the rules already loaded at the point it is parsed,
// so it must appear AFTER any directive that loads the rules to be removed.
// Placing it before has no effect because those rules do not yet exist in the configuration.
//
// Example:
// ```seclang
// SecRule REQUEST_URI "@rx attack" "id:1000,phase:1,log,deny,msg:'My Custom Rule Msg'"
// SecRuleRemoveByMsg "My Custom Rule Msg"
// ```
func directiveSecRuleRemoveByMsg(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.Rules.DeleteByMsg(utils.UnescapeQuotedString(options.Opts))
	return nil
}

// Description: Removes the matching rules from the current configuration context.
// Syntax: SecRuleRemoveById ID|RANGE [ID|RANGE ...]
// ---
// Permanently removes rules by ID or inclusive range from the WAF configuration at
// parse time. The removal applies to all transactions, check the per-transaction run time
// `ctl:ruleRemoveById` action for more granular control when disabling a rule.
//
// Note: This directive operates on the rules already loaded at the point it is parsed,
// so it must appear AFTER any Include directive that loads the rules to be removed.
// Placing it before the include has no effect because those rules do not yet exist in
// the configuration.
//
// Example:
// ```seclang
// SecRule REQUEST_URI "@rx attack" "id:1000,phase:1,log,deny"
// SecRuleRemoveById 1000
// ```
func directiveSecRuleRemoveByID(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	for idOrRange := range strings.FieldsSeq(options.Opts) {
		if idx := strings.Index(idOrRange, "-"); idx == -1 {
			id, err := strconv.Atoi(idOrRange)
			if err != nil {
				return err
			}

			options.WAF.Rules.DeleteByID(id)
		} else {
			if idx == 0 {
				return fmt.Errorf("SecRuleRemoveById: invalid negative id: %s", idOrRange)
			}
			start, err := strconv.Atoi(idOrRange[:idx])
			if err != nil {
				return err
			}

			end, err := strconv.Atoi(idOrRange[idx+1:])
			if err != nil {
				return err
			}

			if start > end {
				return fmt.Errorf("invalid range: %s", idOrRange)
			}

			options.WAF.Rules.DeleteByRange(start, end)
		}
	}

	return nil
}

// Description: Clears the list of MIME types considered for response body buffering,
// allowing you to start populating the list from scratch.
// Syntax: SecResponseBodyMimeTypesClear
//
// Example:
// ```seclang
// SecResponseBodyMimeTypesClear
// ```
func directiveSecResponseBodyMimeTypesClear(options *DirectiveOptions) error {
	if len(options.Opts) > 0 {
		return errors.New("unexpected options")
	}
	options.WAF.ResponseBodyMimeTypes = []string{}
	return nil
}

// Description: Configures which MIME types are to be considered for response body buffering.
// Syntax: SecResponseBodyMimeType MIMETYPE MIMETYPE ...
// Default: text/plain text/html
// ---
// The first SecResponseBodyMimeType directive replaces the default list;
// further directives add MIME types to it.
// Use SecResponseBodyMimeTypesClear to clear previously configured MIME types and start over.
//
// Example:
// ```seclang
// SecResponseBodyMimeType text/plain text/html text/xml
// ```
func directiveSecResponseBodyMimeType(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	// Types are separated by white space and each may be quoted on its own.
	// The first directive replaces the default list; later ones add to it.
	// Only the Clear directive empties the list.
	mimeTypes := strings.Fields(options.Opts)
	for i, mimeType := range mimeTypes {
		mimeTypes[i] = strings.Trim(mimeType, `"'`)
	}
	options.WAF.ResponseBodyMimeTypes = append(options.WAF.ResponseBodyMimeTypes, mimeTypes...)
	return nil
}

// Description: Controls what happens once a response body limit, configured with
// `SecResponseBodyLimit`, is encountered.
// Syntax: SecResponseBodyLimitAction Reject|ProcessPartial
// ---
// By default, Coraza will reject a response body that is longer than specified.
// Some web sites, however, will produce very long responses, making it difficult
// to come up with a reasonable limit. Such sites would have to raise the limit
// significantly to function properly, defying the purpose of having the limit in
// the first place (to control memory consumption). With the ability to choose what
// happens once a limit is reached, site administrators can choose to inspect only
// the first part of the response, the part that can fit into the desired limit, and
// let the rest through. Some could argue that allowing parts of responses to go
// uninspected is a weakness. This is true in theory, but applies only to cases in
// which the attacker controls the output (e.g., can make it arbitrary long). In such
// cases, however, it is not possible to prevent leakage anyway. The attacker could
// compress, obfuscate, or even encrypt data before it is sent back, and therefore
// bypass any monitoring device.
//
// Note: When SecRuleEngine is set to DetectionOnly, this directive is set to
// ProcessPartial to minimize disruptions when initially deploying Coraza.
//
// Example:
// ```seclang
// SecResponseBodyLimitAction ProcessPartial
// ```
func directiveSecResponseBodyLimitAction(options *DirectiveOptions) error {
	switch strings.ToLower(options.Opts) {
	case "reject":
		options.WAF.ResponseBodyLimitAction = types.BodyLimitActionReject
	case "processpartial":
		options.WAF.ResponseBodyLimitAction = types.BodyLimitActionProcessPartial
	default:
		return errors.New("syntax error: SecResponseBodyLimitAction [Reject/ProcessPartial]")
	}
	return nil
}

// Description: Configures the maximum response body size that will be accepted for buffering.
// Syntax: SecResponseBodyLimit [LIMIT_IN_BYTES]
// Default: 524288 (512 Kib)
// ---
// Depends on `SecResponseBodyLimitAction`
// - Reject: Anything over this limit will be rejected with status code 500 (Internal Server Error).
// - ProcessPartial: The first N bytes of the response body will be processed.
// This setting will not affect the responses with MIME types that are not selected for
// buffering. There is a hard limit of 1 GiB.
//
// Example:
// ```seclang
// SecResponseBodyLimit 524288
// ```
func directiveSecResponseBodyLimit(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	limit, err := strconv.ParseInt(options.Opts, 10, 64)
	if err != nil {
		return err
	}
	options.WAF.ResponseBodyLimit = limit
	return nil
}

// Description: Controls what happens once a request body limit, configured with
// SecRequestBodyLimit, is encountered.
// Syntax: SecRequestBodyLimitAction Reject|ProcessPartial
// Default: Reject
// ---
// By default, Coraza will reject a request body that is longer than specified to
// avoid OOM issues while buffering the request body prior the inspection.
//
// Note: When SecRuleEngine is set to DetectionOnly, this directive is set to
// ProcessPartial to minimize disruptions when initially deploying Coraza.
//
// Example:
// ```seclang
// SecRequestBodyLimitAction Reject
// ```
func directiveSecRequestBodyLimitAction(options *DirectiveOptions) error {
	switch strings.ToLower(options.Opts) {
	case "reject":
		options.WAF.RequestBodyLimitAction = types.BodyLimitActionReject
	case "processpartial":
		options.WAF.RequestBodyLimitAction = types.BodyLimitActionProcessPartial
	default:
		return errors.New("syntax error: SecRequestBodyLimitAction [Reject/ProcessPartial]")
	}
	return nil
}

// Description: Configures the maximum request body size that Coraza will store in memory.
// Default: defaults to RequestBodyLimit
// Syntax: SecRequestBodyInMemoryLimit [LIMIT_IN_BYTES]
// ---
// When a `multipart/form-data` request is being processed, once the in-memory limit is reached,
// the request body will start to be streamed into a temporary file on disk.
//
// Example:
// ```seclang
// SecRequestBodyInMemoryLimit 131072
// ```
func directiveSecRequestBodyInMemoryLimit(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	limit, err := strconv.ParseInt(options.Opts, 10, 64)
	if err != nil {
		return err
	}
	options.WAF.SetRequestBodyInMemoryLimit(limit)
	return nil
}

// Description: Controls what happens when rules cannot be retrieved from a remote source: Abort
// fails the configuration load, Warn continues.
// Syntax: SecRemoteRulesFailAction Abort|Warn
// ---
// Example:
// ```seclang
// SecRemoteRulesFailAction Abort
// ```
func directiveSecRemoteRulesFailAction(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	switch strings.ToLower(options.Opts) {
	case "abort":
		options.WAF.AbortOnRemoteRulesFail = true
	case "warn":
		options.WAF.AbortOnRemoteRulesFail = false
	default:
		return errors.New("unknown option")
	}
	return nil
}

// Description: Loads rules from a remote URL.
// Syntax: SecRemoteRules [KEY] URL
// ---
// **Note:** Coraza rejects this directive: fetching rules over the network is not implemented, so
// a configuration using it fails to load with an error rather than being ignored.
//
// Example:
// ```seclang
// SecRemoteRules https://example.com/rules.conf
// ```
func directiveSecRemoteRules(options *DirectiveOptions) error {
	return fmt.Errorf("not implemented")
}

// Description: Would limit the number of connections in the write state per IP address.
// Syntax: SecConnWriteStateLimit [NUMBER]
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecConnWriteStateLimit 50
// ```
func directiveSecConnWriteStateLimit(options *DirectiveOptions) error {
	return nil
}

// Description: Sets an identifier for this Coraza instance, useful when several sensors write to
// a shared log. The value is written to the audit log trailer (part H).
// Syntax: SecSensorID "ID"
// ---
// Example:
// ```seclang
// SecSensorID "sensor-01"
// ```
func directiveSecSensorID(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.SensorID = options.Opts
	return nil
}

// Description: Would limit the number of connections in the read state per IP address.
// Syntax: SecConnReadStateLimit [NUMBER]
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecConnReadStateLimit 50
// ```
func directiveSecConnReadStateLimit(options *DirectiveOptions) error {
	return nil
}

// Description: Would set the PCRE match recursion limit.
// Syntax: SecPcreMatchLimitRecursion [NUMBER]
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect. Coraza matches with RE2, which does not recurse while matching.
//
// Example:
// ```seclang
// SecPcreMatchLimitRecursion 1500
// ```
func directiveSecPcreMatchLimitRecursion(options *DirectiveOptions) error {
	return nil
}

// Description: Would set the PCRE match limit.
// Syntax: SecPcreMatchLimit [NUMBER]
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect. Coraza matches with RE2, which runs in linear time and has no backtracking
// limit to configure.
//
// Example:
// ```seclang
// SecPcreMatchLimit 1500
// ```
func directiveSecPcreMatchLimit(options *DirectiveOptions) error {
	return nil
}

// Description: Would set the API key used by the @rbl operator for Project Honey Pot lookups.
// Syntax: SecHttpBlKey "KEY"
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecHttpBlKey "my_api_key"
// ```
func directiveSecHTTPBlKey(options *DirectiveOptions) error {
	return nil
}

// Description: Would set the path to the Google Safe Browsing database used by @gsbLookup.
// Syntax: SecGsbLookupDb /path/to/db
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecGsbLookupDb /path/to/GsbMalware.dat
// ```
func directiveSecGsbLookupDb(options *DirectiveOptions) error {
	return nil
}

// Description: Would select, by phrase match, which response elements the hashing engine signs.
// Syntax: SecHashMethodPm TYPE PHRASES
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecHashMethodPm HashHref "example.com"
// ```
func directiveSecHashMethodPm(options *DirectiveOptions) error {
	return nil
}

// Description: Would select, by regular expression, which response elements the hashing engine
// signs.
// Syntax: SecHashMethodRx TYPE REGEX
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecHashMethodRx HashHref "^/admin"
// ```
func directiveSecHashMethodRx(options *DirectiveOptions) error {
	return nil
}

// Description: Would set the parameter name carrying the hash added by the response hashing
// engine.
// Syntax: SecHashParam "NAME"
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecHashParam "hmac"
// ```
func directiveSecHashParam(options *DirectiveOptions) error {
	return nil
}

// Description: Would set the key used by the response hashing engine.
// Syntax: SecHashKey [KEY] [KeyOnly|SessionID|RemoteIP]
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecHashKey "my_secret_key" KeyOnly
// ```
func directiveSecHashKey(options *DirectiveOptions) error {
	return nil
}

// Description: Would enable the response hashing engine used to sign links and form fields.
// Syntax: SecHashEngine On|Off
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecHashEngine On
// ```
func directiveSecHashEngine(options *DirectiveOptions) error {
	return nil
}

// Description: Defines the default list of actions, which will be inherited
// by the rules in the same configuration context.
// Default: log,auditlog,pass in every phase without its own SecDefaultAction
// Syntax: SecDefaultAction "phase:2,log,auditlog,deny,status:403"
// ---
// Every rule following a previous `SecDefaultAction` directive in the same configuration
// context will inherit its settings unless more specific actions are used.
//
// Rulesets like OWASP Core Ruleset uses this to define operation modes:
//
// - You can set the default disruptive action to block for phases 1 and 2 and you can force
// a phase 3 rule to be disrupted if the thread score is high.
// - You can set the default disruptive action to deny and each risky rule will interrupt
// the connection.
//
// A phase without a `SecDefaultAction` uses `log,auditlog,pass`, so rules in any phase are
// logged unless they say `nolog` or `noauditlog`. A `SecDefaultAction` replaces it for its phase only.
//
// Important: Every `SecDefaultAction` directive must specify a disruptive action and a processing
// phase and cannot contain metadata actions.
//
// Example:
// ```seclang
// SecDefaultAction "phase:2,log,auditlog,pass"
// ```
func directiveSecDefaultAction(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.Parser.RuleDefaultActions = append(options.Parser.RuleDefaultActions, options.Opts)
	options.Parser.HasRuleDefaultActions = true
	return nil
}

// Description: Would enable per-connection tracking.
// Syntax: SecConnEngine On|Off|DetectOnly
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecConnEngine Off
// ```
func directiveSecConnEngine(options *DirectiveOptions) error {
	/*
		switch opts{
		case "On":
			w.ConnEngine = engine.CONN_ENGINE_ON
			break
		case "Off":
			w.ConnEngine = engine.CONN_ENGINE_OFF
			break
		case "DetectOnly":
			w.ConnEngine = engine.CONN_ENGINE_DETECTONLY
			break
		}
		break
	*/
	return nil
}

// Description: Would set how long persistent collection records are retained, in seconds.
// Syntax: SecCollectionTimeout [SECONDS]
// ---
// **Note:** Coraza accepts this directive for compatibility with ModSecurity configurations, but
// it has no effect.
//
// Example:
// ```seclang
// SecCollectionTimeout 600
// ```
func directiveSecCollectionTimeout(options *DirectiveOptions) error {
	// w.CollectionTimeout, _ = strconv.Atoi(opts)
	return nil
}

// Description: Defines the path to the main audit log file (serial logging format)
// or the concurrent logging index file (concurrent logging format).
// Syntax: SecAuditLog [ABSOLUTE_PATH_TO_LOG_FILE]
// ---
// Example:
// ```seclang
// SecAuditLog "/path/to/audit.log"
// ```
//
// Note: This audit log file is opened on startup when the server typically still runs
// as root. You should not allow non-root users to have write privileges for this file
// or for the directory.
func directiveSecAuditLog(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.AuditLogWriterConfig.Target = options.Opts

	return nil
}

// Description: Configures the type of audit logging mechanism to be used.
// Syntax: SecAuditLogType Serial|Concurrent|HTTPS|Syslog
// ---
// The possible values are:
//
//   - Serial : Audit log entries will be stored in a single file, specified by SecAuditLog.
//     This is convenient for casual use, but it can slow down the server, because only
//     one audit log entry can be written to the file at any one time.
//   - Concurrent : One file per transaction is used for audit logging. This approach is more
//     scalable when heavy logging is required (multiple transactions can be recorded in parallel)
//   - HTTPS : Audit log entries will be sent to the target URL, specified by SecAuditLog.
//   - Syslog : Audit log entries will be sent to the syslog server, specified by SecAuditLog
//     in one of formats: "ADDRESS:PORT" (TCP), "udp://ADDRESS:PORT", or "unixgram:///var/run/syslog".
//     An entry larger than a datagram transport accepts is sent as several consecutive messages,
//     each starting with `[coraza audit log tx_id="ID" part N/M]`.
//
// Example:
// ```seclang
// SecAuditLogType Serial
// ```
func directiveSecAuditLogType(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	writer, err := auditlog.GetWriter(options.Opts)
	if err != nil {
		return err
	}
	options.WAF.SetAuditLogWriter(writer)

	return nil
}

// Description: Select the output format of the AuditLogs. The format can be
// the native AuditLogs format, JSON, or OCSF (Open CyberSecurity Schema Framework).
// Syntax: SecAuditLogFormat JSON|JsonLegacy|Native|OCSF
// Default: Native
//
// Example:
// ```seclang
// SecAuditLogFormat JSON
// ```
func directiveSecAuditLogFormat(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	formatter, err := auditlog.GetFormatter(options.Opts)
	if err != nil {
		return err
	}
	options.WAF.AuditLogWriterConfig.Formatter = formatter

	return nil
}

// Description: Configures the directory where concurrent audit log entries are stored.
// Syntax: SecAuditLogStorageDir [PATH_TO_LOG_DIR]
// ---
// This directive is required only when concurrent audit logging is used. Ensure that you
// specify a file system location with adequate disk space.
//
// Example:
// ```seclang
// SecAuditLogStorageDir /tmp/auditlogs/
// ```
func directiveSecAuditLogStorageDir(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.AuditLogWriterConfig.Dir = options.Opts

	return nil
}

// Description: Configures the mode (permissions) of any directories created for the
// concurrent audit logs, using an octal mode value as parameter (as used in `chmod`).
// Syntax: SecAuditLogDirMode octal_mode|"default"
// Default: 0700
// ---
// The default mode for new audit log directories (0700) only grants access to the owner.
//
// Example:
// ```seclang
// SecAuditLogDirMode 02750
// ```
func directiveSecAuditLogDirMode(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	auditLogDirMode, err := strconv.ParseInt(options.Opts, 8, 32)
	if err != nil {
		return err
	}
	options.WAF.AuditLogWriterConfig.DirMode = fs.FileMode(auditLogDirMode)

	return nil
}

// Description: Configures the mode (permissions) of any files created for concurrent
// audit logs using an octal mode (as used in `chmod`). See `SecAuditLogDirMode` for
// controlling the mode of created audit log directories.
// Syntax: SecAuditLogFileMode octal_mode|"default"
// Default: 0600
// ---
// Example:
// ```seclang
// SecAuditLogFileMode 00640
// ```
func directiveSecAuditLogFileMode(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	auditLogFileMode, err := strconv.ParseInt(options.Opts, 8, 32)
	if err != nil {
		return err
	}
	options.WAF.AuditLogWriterConfig.FileMode = fs.FileMode(auditLogFileMode)

	return nil
}

// Description: Configures which response status code is to be considered relevant
// for the purpose of audit logging.
// Syntax: SecAuditLogRelevantStatus [REGEX]
// ---
// The main purpose of this directive is to allow you to configure audit logging for
// only the transactions that have the status code that matches the supplied regular
// expression.
//
// Example:
// ```seclang
// SecAuditLogRelevantStatus "^(?:5|4(?:0[0-35-9]|[1-9][0-9]))"
// ```
// This example would log all 5xx and 4xx level status codes,
// except for 404s. Although you could achieve the same effect with a rule in phase 5,
// `SecAuditLogRelevantStatus` is sometimes better, because it continues to work even when
// `SecRuleEngine` is disabled.
//
// Note: Must have `SecAuditEngine` set to `RelevantOnly`. Additionally, the auditlog action
// is present by default in rules, this will make the engine bypass the `SecAuditLogRelevantStatus`
// and send rule matches to the audit log regardless of status. You must specify noauditlog in the
// rules manually or set it in `SecDefaultAction`.
func directiveSecAuditLogRelevantStatus(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	re, err := options.WAF.Memoizer().Do("regexp:"+options.Opts, func() (any, error) { return regexp.Compile(options.Opts) })
	if err != nil {
		return err
	}

	options.WAF.AuditLogRelevantStatus = re.(*regexp.Regexp)
	return nil
}

// Description: Defines which parts of each transaction are going to be recorded
// in the audit log. Each part is assigned a single letter; when a letter appears
// in the list then the equivalent part will be recorded. See below for the list of
// all parts.
// Syntax: SecAuditLogParts [PARTLETTERS]
// Default: ABCFHZ
// ---
// Example:
// ```seclang
// SecAuditLogParts ABCFHZ
// ```
//
// Available audit log parts:
//
// - A: Audit log header (mandatory).
// - B: Request headers.
// - C: Request body (present only if the request body exists and Coraza is configured
// to intercept it. This would require `SecRequestBodyAccess` to be set to on). A body larger
// than `SecRequestBodyInMemoryLimit` is cut to that many bytes, followed by `... (N bytes omitted)`.
// - D: Reserved for intermediary response headers; not implemented yet.
// - E: Intermediary response body (present only if Coraza is configured to intercept
// response bodies, and if the audit log engine is configured to record it. Intercepting
// response bodies requires `SecResponseBodyAccess` to be enabled). Intermediary response
// body is the same as the actual response body unless Coraza intercepts the intermediary
// response body, in which case the actual response body will contain the error message.
// - F: Final response headers.
// - G: Reserved for the actual response body; not implemented yet.
// - H: Audit log trailer.
// - I: This part is a replacement for part C. It will log the same data as C in all cases except when
// `multipart/form-data` encoding in used. In this case, it will log a fake `application/x-www-form-urlencoded`
// body that contains the information about parameters but not about the files. This is handy if
// you don’t want to have (often large) files stored in your audit logs; not implemented yet.
// - J: This part contains information about the files uploaded using `multipart/form-data` encoding. Available from Coraza v3.7.0.
// - K: This part contains a full list of every rule that matched (one per line) in the order they were
// matched. The rules are fully qualified and will thus show inherited actions and default operators.
// - Z: Final boundary, signifies the end of the entry (mandatory).
func directiveSecAuditLogParts(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	var err error
	options.WAF.AuditLogParts, err = types.ParseAuditLogParts(options.Opts)
	return err
}

// Description: Configures the audit logging engine.
// Syntax: SecAuditEngine RelevantOnly
// Default: Off
// ---
// The `SecAuditEngine` directive is used to configure the audit engine, which logs complete
// transactions.
//
// The possible values for the audit log engine are as follows:
//   - On: log all transactions
//   - Off: do not log any transactions
//   - RelevantOnly: only the log transactions that have triggered a warning or an error, or have
//     a status code that is considered to be relevant (as determined by the `SecAuditLogRelevantStatus`
//     directive)
//
// Note: If you need to change the audit log engine configuration on a per-transaction basis (e.g.,
// in response to some transaction data), use the `ctl` action.
//
// The following example demonstrates how `SecAuditEngine` is used:
// ```seclang
// SecAuditEngine RelevantOnly
// SecAuditLog logs/audit/audit.log
// SecAuditLogParts ABCFHZ
// SecAuditLogType concurrent
// SecAuditLogStorageDir logs/audit
// SecAuditLogRelevantStatus ^(?:5|4(?:0[0-35-9]|[1-9][0-9]))
// ```
func directiveSecAuditEngine(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	au, err := types.ParseAuditEngineStatus(options.Opts)
	options.WAF.AuditEngine = au
	return err
}

// Description: Sets the directory where persistent collection data is stored.
// Syntax: SecDataDir /path/to/dir
// ---
// Example:
// ```seclang
// SecDataDir /tmp/coraza/data
// ```
func directiveSecDataDir(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	options.WAF.DataDir = options.Opts
	return nil
}

// Description: Configures whether intercepted files will be kept after the transaction is processed.
// Syntax: SecUploadKeepFiles On|RelevantOnly|Off
// Default: Off
// ---
// The `SecUploadKeepFiles` directive is used to configure whether intercepted files are
// preserved on disk after the transaction is processed.
// This directive requires the storage directory to be defined (using `SecUploadDir`).
//
// Possible values are:
//   - On: Keep all uploaded files.
//   - Off: Do not keep uploaded files.
//   - RelevantOnly: Keep only uploaded files that matched at least one rule that would be
//     logged (excluding rules with the `nolog` action).
//
// Example:
// ```seclang
// SecUploadKeepFiles RelevantOnly
// ```
func directiveSecUploadKeepFiles(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	status, err := types.ParseUploadKeepFilesStatus(options.Opts)
	if err != nil {
		return err
	}

	if !environment.HasAccessToFS && status != types.UploadKeepFilesOff {
		return fmt.Errorf("SecUploadKeepFiles: cannot enable keeping uploaded files: filesystem access is disabled")
	}

	options.WAF.UploadKeepFiles = status
	return nil
}

// Description: Sets the file mode applied to files stored by SecUploadDir. The value is parsed as
// octal.
// Syntax: SecUploadFileMode OCTAL_MODE
// ---
// Example:
// ```seclang
// SecUploadFileMode 0600
// ```
func directiveSecUploadFileMode(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	fm, err := strconv.ParseInt(options.Opts, 8, 32)
	if err != nil {
		return err
	}
	options.WAF.UploadFileMode = fs.FileMode(fm)
	return nil
}

// Description: Sets the maximum number of file parts of a multipart request body that
// are stored.
// Default: 100
// Syntax: SecUploadFileLimit [NUMBER]
// ---
// Past the limit the multipart processor keeps parsing: later file parts are listed in
// FILES, FILES_NAMES and FILES_SIZES but their content is discarded instead of written
// to a temp file, and later fields are inspected as usual. It sets
// MULTIPART_FILE_LIMIT_EXCEEDED and MULTIPART_STRICT_ERROR to 1, so rule 200003 in
// coraza.conf-recommended rejects the request. Every file part counts, with or without
// filesystem access. A quoted-printable file part writes a second, decoded temp file,
// so at most twice the limit of temp files are written. 0 disables the limit.
//
// Example:
// ```seclang
// SecUploadFileLimit 10
// ```
func directiveSecUploadFileLimit(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	limit, err := strconv.Atoi(options.Opts)
	if err != nil {
		return err
	}
	if limit < 0 {
		return errors.New("SecUploadFileLimit must not be negative")
	}
	options.WAF.UploadFileLimit = limit
	return nil
}

// Description: Configures the directory where uploaded files will be stored.
// Syntax: SecUploadDir /path/to/dir
// Default: ""
// ---
// This directive is required when enabling SecUploadKeepFiles.
//
// Example:
// ```seclang
// SecUploadDir /tmp/coraza/uploads
// ```
func directiveSecUploadDir(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	if environment.HasAccessToFS {
		if err := environment.IsDirWritable(options.Opts); err != nil {
			return fmt.Errorf("filesystem access check: %w. Check SecUploadDir provided dir: %s", err, options.Opts)
		}
	} else {
		return fmt.Errorf("SecUploadDir directive is not effective because of no access to the filesystem")
	}
	options.WAF.UploadDir = options.Opts
	return nil
}

// Description: Configures the maximum request body size Coraza will accept for
// buffering, excluding the size of any files being transported in the request.
// This directive is useful to reduce susceptibility to DoS attacks when someone is
// sending request bodies of very large sizes. Web applications that require file uploads
// must configure `SecRequestBodyLimit` to a high value, but because large files are streamed
// to disk, file uploads will not increase memory consumption. However, it’s still possible
// for someone to take advantage of a large request body limit and send non-upload requests
// with large body sizes. This directive eliminates that loophole.
// Default: 1048576 (1 MB)
// Syntax: SecRequestBodyNoFilesLimit 131072
// ---
// Generally speaking, the default value is not small enough. For most applications, you
// should be able to reduce it down to 128 KB or lower. Anything over the limit will be
// rejected with status code 413 (Request Entity Too Large). There is a hard limit of 1 GiB.
//
// Note: not implemented yet
//
// Example:
// ```seclang
// SecRequestBodyNoFilesLimit 131072
// ```
func directiveSecRequestBodyNoFilesLimit(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	var err error
	options.WAF.RequestBodyNoFilesLimit, err = strconv.ParseInt(options.Opts, 10, 64)
	return err
}

// Description: Path to the Coraza debug log file.
// Syntax: SecDebugLog [ABSOLUTE_PATH_TO_DEBUG_LOG]
// ---
// Logs will be written to this file. Make sure the process user has write access to the
// directory.
//
// Example:
// ```seclang
// SecDebugLog /var/log/coraza/debug.log
// ```
func directiveSecDebugLog(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	return options.WAF.SetDebugLogPath(options.Opts)
}

// Description: Configures the verboseness of the debug log data.
// Default: 3
// Syntax: SecDebugLogLevel [LOG_LEVEL]
// ---
// Depending on the implementation, errors ranging from 1 to 2 might be directly
// logged to the connector error log. For example, level 1 (error) logs will be
// written to caddy server error logs.
// The possible values for the debug log level are:
//
// - 0:   No logging (least verbose)
// - 1:   Error
// - 2:   Warn
// - 3:   Info
// - 4-8: Debug
// - 9:   Trace (most verbose)
//
// Levels outside the 0-9 range will default to level 3 (Info)
//
// Example:
// ```seclang
// SecDebugLogLevel 3
// ```
func directiveSecDebugLogLevel(options *DirectiveOptions) error {
	lvl, err := strconv.ParseInt(options.Opts, 10, 8)
	if err != nil {
		return err
	}
	return options.WAF.SetDebugLogLevel(debuglog.Level(lvl))
}

// Description: Updates the target (variable) list of the specified rule(s).
// Syntax: SecRuleUpdateTargetById ID|RANGE [ID|RANGE ...] TARGET1[|TARGET2|TARGET3]
// ---
// This directive will append variables to the specified rule with the targets provided in the second parameter.
// The rule ID can be single IDs or ranges of IDs. The targets are separated by a pipe character.
// It applies only to rules already loaded, so place it after the rules it updates
// (for example after `Include crs/*.conf`). An ID or range that matches no loaded
// rule is skipped after its targets are checked, and the only notice is a warning
// in the debug log.
// ModSecurity's replacement-target form, with a second target argument, is rejected.
//
// Example:
// ```seclang
// SecRuleUpdateTargetById 7 "!REQUEST_HEADERS:/xyz/"
// ```
func directiveSecRuleUpdateTargetByID(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	idsOrRanges, variables, err := splitUpdateTargetArguments(options.Opts)
	if err != nil {
		return err
	}
	if len(idsOrRanges) == 0 {
		return errors.New("syntax error: SecRuleUpdateTargetById id \"VARIABLES\"")
	}
	// A rule matched by several ids or ranges of the list is updated once.
	updated := map[*corazawaf.Rule]bool{}
	for _, idOrRange := range idsOrRanges {
		if idx := strings.Index(idOrRange, "-"); idx == -1 {
			id, err := strconv.Atoi(idOrRange)
			if err != nil {
				return err
			}
			if err := updateTargetBySingleID(id, variables, options, updated); err != nil {
				return err
			}
		} else {
			if idx == 0 {
				return fmt.Errorf("SecRuleUpdateTargetById: invalid negative id: %s", idOrRange)
			}
			start, err := strconv.Atoi(idOrRange[:idx])
			if err != nil {
				return err
			}

			end, err := strconv.Atoi(idOrRange[idx+1:])
			if err != nil {
				return err
			}
			if start == end {
				if err := updateTargetBySingleID(start, variables, options, updated); err != nil {
					return err
				}
				continue
			}
			if start > end {
				return fmt.Errorf("invalid range: %s", idOrRange)
			}

			// Indexed, not ranged: GetRules returns []Rule by value, so &rule
			// would point at the loop copy and every target added below would
			// be discarded when the iteration ends.
			rules := options.WAF.Rules.GetRules()
			matched := false
			for i := range rules {
				// A SecMarker, or the landing point of a removed rule, is not a rule to update.
				if rules[i].SecMark_ == "" && rules[i].ID_ >= start && rules[i].ID_ <= end {
					matched = true
					if updated[&rules[i]] {
						continue
					}
					updated[&rules[i]] = true
					rp := RuleParser{
						rule: &rules[i],
						options: RuleOptions{
							WAF: options.WAF,
						},
						defaultActions: map[types.RulePhase][]ruleAction{},
					}
					if err := rp.ParseVariables(removeArgumentQuotes(variables)); err != nil {
						return err
					}
				}
			}
			if !matched {
				if err := checkTargetsWithoutRule(variables, options); err != nil {
					return err
				}
				options.WAF.Logger.Warn().Str("rule_range", idOrRange).Msg("SecRuleUpdateTargetById: rule not found, skipping")
			}
		}
	}
	return nil
}

var errUpdateTargetReplacement = errors.New("SecRuleUpdateTargetById: the replacement-target form (a second target argument) is not supported")

// splitUpdateTargetArguments splits the options of SecRuleUpdateTargetById into its ids and ranges
// and its target list. A target list in double quotes is one argument, blanks inside it included,
// as the action list of SecRuleUpdateActionById, and must have its closing quote. ModSecurity's
// replacement-target form, a second target argument after the list, is rejected rather than half applied.
func splitUpdateTargetArguments(opts string) ([]string, string, error) {
	var ids []string
	var variables string
	if q := strings.IndexByte(opts, '"'); q > 0 && (opts[q-1] == ' ' || opts[q-1] == '\t') {
		ids = strings.Fields(opts[:q])
		variables = strings.TrimSpace(opts[q:])
		list, after, err := cutQuotedString(variables)
		if err != nil {
			return nil, "", fmt.Errorf("SecRuleUpdateTargetById: invalid target list: %w", err)
		}
		if strings.TrimSpace(after) != "" {
			return nil, "", errUpdateTargetReplacement
		}
		variables = list
	} else {
		ids = strings.Fields(opts)
		if len(ids) > 0 {
			// The last element is expected to be the variable(s)
			variables = ids[len(ids)-1]
			ids = ids[:len(ids)-1]
		}
	}
	// An id or range starts with a digit, or with '-' (rejected later as a negative id).
	// Anything else just before the target list is a target: the replacement-target form.
	if n := len(ids); n > 0 {
		if c := ids[n-1][0]; c != '-' && (c < '0' || c > '9') {
			return nil, "", errUpdateTargetReplacement
		}
	}
	return ids, variables, nil
}

// removeArgumentQuotes trims double quotes and removes a matched pair of single quotes.
func removeArgumentQuotes(arg string) string {
	return utils.MaybeRemoveQuotes(strings.Trim(arg, "\""))
}

// checkTargetsWithoutRule parses the targets into a scratch rule, so that an invalid
// target list fails even when the id or range matches no rule.
func checkTargetsWithoutRule(variables string, options *DirectiveOptions) error {
	rp := RuleParser{
		rule: corazawaf.NewRule(),
		options: RuleOptions{
			WAF: options.WAF,
		},
		defaultActions: map[types.RulePhase][]ruleAction{},
	}
	return rp.ParseVariables(removeArgumentQuotes(variables))
}

func updateTargetBySingleID(id int, variables string, options *DirectiveOptions, updated map[*corazawaf.Rule]bool) error {

	rule := options.WAF.Rules.FindByID(id)
	if rule == nil {
		if err := checkTargetsWithoutRule(variables, options); err != nil {
			return err
		}
		options.WAF.Logger.Warn().Int("rule_id", id).Msg("SecRuleUpdateTargetById: rule not found, skipping")
		return nil
	}
	if updated[rule] {
		return nil
	}
	updated[rule] = true
	rp := RuleParser{
		rule: rule,
		options: RuleOptions{
			WAF: options.WAF,
		},
		defaultActions: map[types.RulePhase][]ruleAction{},
	}
	return rp.ParseVariables(removeArgumentQuotes(variables))
}

// hasDisruptiveActions checks if any of the parsed actions are disruptive.
// Returns true if at least one action has ActionTypeDisruptive, false otherwise.
func hasDisruptiveActions(actions []ruleAction) bool {
	for _, action := range actions {
		if action.Atype == plugintypes.ActionTypeDisruptive {
			return true
		}
	}
	return false
}

// Description: Updates the action list of the specified rule(s).
// Syntax: SecRuleUpdateActionById ID|RANGE [ID|RANGE ...] ACTIONLIST
// ---
// This directive will overwrite the action list of the specified rule with the actions provided in the second parameter.
// It has two limitations: it cannot be used to change the ID or phase of a rule.
// Only the actions that can appear only once are overwritten.
// The actions that are allowed to appear multiple times in a list, will be appended to the end of the list.
// The following example demonstrates how `SecRuleUpdateActionById` is used:
// ```seclang
// SecRuleUpdateActionById 12345 "deny,status:403"
// ```
// The rule ID can be single IDs or ranges of IDs.
// It applies only to rules already loaded, so place it after the rules it updates
// (for example after `Include crs/*.conf`). An ID or range that matches no loaded
// rule is skipped after its actions are checked, and the only notice is a warning
// in the debug log.
func directiveSecRuleUpdateActionByID(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	var idsOrRanges []string
	var actions string
	if q := strings.IndexByte(options.Opts, '"'); q >= 0 {
		// A quoted action list is one argument, blanks inside it included
		// (SecRuleUpdateActionById 1001 "deny, status:403"). Like the action list of
		// SecRule, it ends at its first unescaped closing quote and nothing may follow,
		// so a stray line continuation cannot pull the next directive into it.
		idsOrRanges = strings.Fields(options.Opts[:q])
		list, after, err := cutQuotedString(options.Opts[q:])
		if err != nil || strings.TrimSpace(after) != "" {
			return fmt.Errorf("SecRuleUpdateActionById: invalid action list: %q", options.Opts[q:])
		}
		actions = list
	} else {
		idsOrRanges = strings.Fields(options.Opts)
		if len(idsOrRanges) > 0 {
			// The last element is expected to be the action(s)
			actions = idsOrRanges[len(idsOrRanges)-1]
			idsOrRanges = idsOrRanges[:len(idsOrRanges)-1]
		}
	}
	if len(idsOrRanges) < 1 || actions == "" {
		return errors.New("syntax error: SecRuleUpdateActionById id \"ACTION1,ACTION2,...\"")
	}
	// The id of a rule cannot be updated: an id action would give every listed rule the
	// same id. Reject it before any rule is changed.
	listed, err := parseActions(options.WAF.Logger, strings.Trim(actions, "\""))
	if err != nil {
		return err
	}
	for _, a := range listed {
		if a.Key == "id" {
			return errors.New("SecRuleUpdateActionById: the id of a rule cannot be updated")
		}
	}
	// A rule matched by several ids or ranges of the list is updated once.
	updated := map[*corazawaf.Rule]bool{}
	for _, idOrRange := range idsOrRanges {
		if idx := strings.Index(idOrRange, "-"); idx == -1 {
			id, err := strconv.Atoi(idOrRange)
			if err != nil {
				return err
			}
			if err := updateActionBySingleID(id, actions, options, updated); err != nil {
				return err
			}
		} else {
			if idx == 0 {
				return fmt.Errorf("SecRuleUpdateActionById: invalid negative id: %s", idOrRange)
			}
			start, err := strconv.Atoi(idOrRange[:idx])
			if err != nil {
				return err
			}

			end, err := strconv.Atoi(idOrRange[idx+1:])
			if err != nil {
				return err
			}
			if start == end {
				if err := updateActionBySingleID(start, actions, options, updated); err != nil {
					return err
				}
				continue
			}
			if start > end {
				return fmt.Errorf("invalid range: %s", idOrRange)
			}

			// Parse actions once to check if any are disruptive.
			// Trim surrounding quotes because the SecLang syntax uses quoted action lists
			// (e.g., SecRuleUpdateActionById 1004 "pass") and strings.Fields preserves them.
			trimmedActions := strings.Trim(actions, "\"")
			parsedActions, err := parseActions(options.WAF.Logger, trimmedActions)
			if err != nil {
				return err
			}

			// Check if any of the new actions are disruptive
			hasDisruptiveAction := hasDisruptiveActions(parsedActions)

			rules := options.WAF.Rules.GetRules()
			matched := false
			for i := range rules {
				// A SecMarker, or the landing point of a removed rule, is not a rule to update.
				if rules[i].SecMark_ != "" || rules[i].ID_ < start || rules[i].ID_ > end {
					continue
				}
				matched = true
				if updated[&rules[i]] {
					continue
				}
				updated[&rules[i]] = true

				ruleActions, err := resolveBlockAction(parsedActions, rules[i].Phase_, options)
				if err != nil {
					return err
				}

				// Only clear disruptive actions if the update contains a disruptive action
				if hasDisruptiveAction {
					rules[i].ClearDisruptiveActions()
				}

				rp := RuleParser{
					rule: &rules[i],
					options: RuleOptions{
						WAF: options.WAF,
					},
					defaultActions: map[types.RulePhase][]ruleAction{},
				}
				if err := rp.applyParsedActions(ruleActions); err != nil {
					return err
				}
			}
			if !matched {
				if err := checkActionsWithoutRule(parsedActions, options); err != nil {
					return err
				}
				options.WAF.Logger.Warn().Str("rule_range", idOrRange).Msg("SecRuleUpdateActionById: rule not found, skipping")
			}
		}
	}
	return nil
}

// resolveBlockAction replaces `block` in an update list with the disruptive action of the
// SecDefaultAction for the phase, or of the built-in default actions when the phase has none.
// `block` is kept only when that list has no disruptive action.
func resolveBlockAction(acts []ruleAction, phase types.RulePhase, options *DirectiveOptions) ([]ruleAction, error) {
	hasBlock := false
	for _, a := range acts {
		if a.Key == "block" {
			hasBlock = true
			break
		}
	}
	if !hasBlock {
		return acts, nil
	}
	rp := RuleParser{
		options:        RuleOptions{WAF: options.WAF},
		defaultActions: map[types.RulePhase][]ruleAction{},
	}
	if options.Parser.HasRuleDefaultActions {
		for _, da := range options.Parser.RuleDefaultActions {
			if err := rp.ParseDefaultActions(da); err != nil {
				return nil, err
			}
		}
	}
	if rp.defaultActions[phase] == nil {
		if err := rp.ParseDefaultActions(fmt.Sprintf("phase:%d,%s", phase, defaultActions)); err != nil {
			return nil, err
		}
	}
	var disruptive *ruleAction
	for i, d := range rp.defaultActions[phase] {
		if d.Atype == plugintypes.ActionTypeDisruptive {
			disruptive = &rp.defaultActions[phase][i]
		}
	}
	if disruptive == nil {
		return acts, nil
	}
	res := make([]ruleAction, 0, len(acts))
	for _, a := range acts {
		if a.Key == "block" {
			a = *disruptive
		}
		res = append(res, a)
	}
	return res, nil
}

// checkActionsWithoutRule applies the actions to a scratch rule, so that an invalid action
// or action argument fails even when the id or range matches no rule.
func checkActionsWithoutRule(actions []ruleAction, options *DirectiveOptions) error {
	rp := RuleParser{
		rule: corazawaf.NewRule(),
		options: RuleOptions{
			WAF: options.WAF,
		},
		defaultActions: map[types.RulePhase][]ruleAction{},
	}
	return rp.applyParsedActions(actions)
}

func updateActionBySingleID(id int, actions string, options *DirectiveOptions, updated map[*corazawaf.Rule]bool) error {
	// Parse actions first to check if any are disruptive.
	// Trim surrounding quotes from the SecLang action list syntax.
	trimmedActions := strings.Trim(actions, "\"")
	parsedActions, err := parseActions(options.WAF.Logger, trimmedActions)
	if err != nil {
		return err
	}

	rule := options.WAF.Rules.FindByID(id)
	if rule == nil {
		if err := checkActionsWithoutRule(parsedActions, options); err != nil {
			return err
		}
		options.WAF.Logger.Warn().Int("rule_id", id).Msg("SecRuleUpdateActionById: rule not found, skipping")
		return nil
	}
	if updated[rule] {
		return nil
	}
	updated[rule] = true

	// Check if any of the new actions are disruptive.
	// hasDisruptiveActions returns false when parsedActions is empty or contains
	// only non-disruptive actions, preserving existing disruptive actions on the rule.
	hasDisruptiveAction := hasDisruptiveActions(parsedActions)

	// Only clear disruptive actions if the update contains a disruptive action
	// This matches ModSecurity behavior where SecRuleUpdateActionById replaces
	// disruptive actions but preserves them if only non-disruptive actions are updated
	if hasDisruptiveAction {
		rule.ClearDisruptiveActions()
	}

	parsedActions, err = resolveBlockAction(parsedActions, rule.Phase_, options)
	if err != nil {
		return err
	}

	// Apply the parsed actions to the rule without re-parsing
	rp := RuleParser{
		rule: rule,
		options: RuleOptions{
			WAF: options.WAF,
		},
		defaultActions: map[types.RulePhase][]ruleAction{},
	}
	return rp.applyParsedActions(parsedActions)
}

// Description: Updates the target (variable) list of the specified rule(s) by tag.
// Syntax: SecRuleUpdateTargetByTag TAG TARGET1[|TARGET2|TARGET3]
// ---
// As an alternative to `SecRuleUpdateTargetById`, this directive will append variables to the specified rule
// with the targets provided in the second parameter. It can be handy for updating an entire group of rules.
// Matching is by case-sensitive string equality. The targets are separated by a pipe character.
//
// Note: OWASP CRS provides a list of [supported tags](https://coreruleset.org/docs/3-about-rules/metadata/#tags-about-rule-classification).
//
// Example:
// ```seclang
// SecRuleUpdateTargetByTag "attack-sqli" "!ARGS:query"
// ```
func directiveSecRuleUpdateTargetByTag(options *DirectiveOptions) error {
	tagAndvars := strings.Fields(options.Opts)
	if len(tagAndvars) != 2 {
		return errors.New("syntax error: SecRuleUpdateTargetByTag tag \"VARIABLES\"")
	}

	// Indexed, not ranged: see the note in directiveSecRuleUpdateTargetByID.
	rules := options.WAF.Rules.GetRules()
	for i := range rules {
		inputTag := removeArgumentQuotes(tagAndvars[0])
		if utils.InSlice(inputTag, rules[i].Tags_) {
			rp := RuleParser{
				rule: &rules[i],
				options: RuleOptions{
					WAF: options.WAF,
				},
				defaultActions: map[types.RulePhase][]ruleAction{},
			}
			inputVars := removeArgumentQuotes(tagAndvars[1])
			if err := rp.ParseVariables(inputVars); err != nil {
				return err
			}
		}
	}
	return nil
}

// Description: Updates the target (variable) list of the specified rule(s) by message.
// Syntax: SecRuleUpdateTargetByMsg MSG TARGET1[|TARGET2|TARGET3]
// ---
// Appends the targets provided in the second parameter to every rule whose `msg` equals the first
// parameter, or excludes them when prefixed with `!`. Matching is by case-sensitive string equality.
// The message may contain spaces. The targets are separated by a pipe character.
//
// Example:
// ```seclang
// SecRuleUpdateTargetByMsg "SQL Injection Attack" "!ARGS:query"
// ```
func directiveSecRuleUpdateTargetByMsg(options *DirectiveOptions) error {
	const syntaxErr = "syntax error: SecRuleUpdateTargetByMsg \"msg\" \"VARIABLES\""
	opts := strings.TrimSpace(options.Opts)
	// The message may contain spaces, so split at the last whitespace.
	i := strings.LastIndexAny(opts, " \t")
	if i < 0 {
		return errors.New(syntaxErr)
	}
	msg := strings.TrimSpace(strings.Trim(strings.TrimSpace(opts[:i]), "\""))
	inputVars := strings.Trim(opts[i+1:], "\"")
	if msg == "" || inputVars == "" || strings.Contains(msg, "\"") {
		return errors.New(syntaxErr)
	}

	// Indexed, not ranged: see the note in directiveSecRuleUpdateTargetByID.
	rules := options.WAF.Rules.GetRules()
	for i := range rules {
		// Rules without a msg action have a nil Msg.
		if rules[i].Msg == nil || rules[i].Msg.String() != msg {
			continue
		}
		rp := RuleParser{
			rule: &rules[i],
			options: RuleOptions{
				WAF: options.WAF,
			},
			defaultActions: map[types.RulePhase][]ruleAction{},
		}
		if err := rp.ParseVariables(inputVars); err != nil {
			return err
		}
	}
	return nil
}

// Description: Continues loading a rule set when a rule fails to compile, instead of aborting.
// Enabling it logs a warning: a faulty rule that does not load cannot protect anything, so this
// is a migration aid rather than a setting to run with. When a SecRule that is a link of a chain
// fails, the whole chain is dropped.
// A rule or chain dropped this way was never loaded and leaves nothing in its place: a `skipAfter`
// that names its id finds no target and skips the rest of the phase, as it does for a marker that
// is not defined. This differs from a rule removed with `SecRuleRemoveById`, `SecRuleRemoveByTag`
// or `SecRuleRemoveByMsg`, which stays the place where the skip ends.
// Syntax: SecIgnoreRuleCompilationErrors On|Off
// ---
// Example:
// ```seclang
// SecIgnoreRuleCompilationErrors Off
// ```
func directiveSecIgnoreRuleCompilationErrors(options *DirectiveOptions) error {
	b, err := parseBoolean(options.Opts)
	if err != nil {
		return err
	}
	if b {
		options.WAF.Logger.Warn().
			Msg(`Running in Compatibility Mode (SecIgnoreRuleCompilationErrors On), 
			which may cause unexpected behavior on faulty rules.`)
	}
	options.Parser.IgnoreRuleCompilationErrors = b
	return nil
}

// Description: Defines a named, inline dataset that operators such as @pmFromDataset and
// @ipMatchFromDataset can reference. The records are given as a backtick-quoted block, one per
// line.
// Syntax: SecDataset NAME `\n...\n`
// ---
// Example:
// ```seclang
// SecDataset test `
// 123
// 456
// `
// ```
func directiveSecDataset(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	name, d, ok := strings.Cut(options.Opts, " ")
	if !ok {
		return errors.New("syntax error: SecDataset name `\n...\n`")
	}
	if _, ok := options.Datasets[name]; ok {
		options.WAF.Logger.Warn().
			Str("dataset_name", name).
			Msg("Dataset already exists, overwriting")
	}
	var arr []string
	// Drop blanks around the block first, or an opening backtick after extra blanks stays as a record.
	data := strings.Trim(utils.TrimASCIISpace(d), "`")
	for s := range strings.SplitSeq(data, "\n") {
		s = utils.TrimASCIISpace(s)
		if s == "" || s[0] == '#' {
			continue
		}
		arr = append(arr, s)
	}
	options.Datasets[name] = arr
	return nil
}

// Description: Configures the maximum number of arguments Coraza keeps from each source.
// Default: 1000
// Syntax: SecArgumentsLimit [LIMIT]
// ---
// The query string (ARGS_GET), the path (ARGS_PATH), and urlencoded, multipart or JSON
// request bodies (ARGS_POST) are each counted separately; JSON response bodies (RESPONSE_ARGS)
// use the same limit, and so do XML request bodies (XML), whose attribute values and text
// values share one count. SecJsonArgumentsLimit, when set, replaces the limit for JSON
// bodies. Arguments beyond the limit are dropped and ARGUMENTS_LIMIT_REACHED
// is set to 1, so a rule can reject the request (see rules 200004 and 200005 in
// coraza.conf-recommended) or the parsed response (rule 200012). A dropped request body
// argument also sets REQBODY_ERROR to 1 and adds "SecArgumentsLimit exceeded" to
// REQBODY_ERROR_MSG, prefixed with the active body processor, if any
// ("JSON: SecArgumentsLimit exceeded"), so rule 200002 can reject the request in
// configurations that predate rules 200004/200005. The value must be greater than 0.
// The @validateSchema operator also refuses JSON documents with more values than this
// limit.
//
// Note: ModSecurity v2 sets REQBODY_ERROR for every request-argument origin. Coraza
// sets it for request-body arguments only; query and path overflows set only
// ARGUMENTS_LIMIT_REACHED.
//
// Note: ModSecurity does not apply the limit to the XML collection, only to the
// arguments built from an XML body when SecParseXmlIntoArgs is enabled. Coraza
// applies it to the XML collection, and stops reading the body at that point
// (see ADR-0084).
//
// Example:
// ```seclang
// SecArgumentsLimit 1000
// ```
func directiveSecArgumentsLimit(options *DirectiveOptions) error {
	limit, err := strconv.Atoi(options.Opts)
	if err != nil {
		return err
	}
	if limit <= 0 {
		return errors.New("argument limit should be bigger than 0")
	}
	options.WAF.ArgumentLimit = limit
	return nil
}

// Description: Configures the maximum number of values Coraza keeps from a JSON body.
// Default: the value of SecArgumentsLimit
// Syntax: SecJsonArgumentsLimit [LIMIT]
// ---
// The JSON body processor flattens every leaf of a request body into ARGS_POST, and
// of a response body into RESPONSE_ARGS. This directive bounds those values instead
// of SecArgumentsLimit, so a deployment that receives large legitimate JSON documents
// can raise it without raising the limit on query and form arguments. Values beyond
// the limit are dropped and handled like those beyond SecArgumentsLimit:
// ARGUMENTS_LIMIT_REACHED is set to 1 and, for a request body, REQBODY_ERROR is set
// too, with the same "SecArgumentsLimit exceeded" reason. When the directive is not
// used, JSON bodies follow SecArgumentsLimit. The value must be greater than 0.
//
// The @validateSchema operator is not affected: it keeps refusing JSON documents with
// more values than SecArgumentsLimit.
//
// Example:
// ```seclang
// SecJsonArgumentsLimit 5000
// ```
func directiveSecJsonArgumentsLimit(options *DirectiveOptions) error {
	limit, err := strconv.Atoi(options.Opts)
	if err != nil {
		return err
	}
	if limit <= 0 {
		return errors.New("json argument limit should be bigger than 0")
	}
	options.WAF.JsonArgumentLimit = limit
	return nil
}

// Description: Enables or disables pre-filtering for the @rx operator.
// Syntax: SecRxPreFilter On|Off
// Default: Off
// ---
// When enabled, Coraza analyses each regex pattern at rule-load time to extract required
// literal substrings and compute the minimum match length. At request time these fast
// checks run before the full regex, allowing the engine to skip the regex entirely when
// an input clearly cannot match.
//
// **Warning:** This is an experimental feature.
//
// Example:
// ```seclang
// SecRxPreFilter On
// ```
func directiveSecRxPreFilter(options *DirectiveOptions) error {
	if len(options.Opts) == 0 {
		return errEmptyOptions
	}

	b, err := parseBoolean(options.Opts)
	if err != nil {
		return err
	}
	options.WAF.RxPreFilterEnabled = b
	return nil
}

func parseBoolean(data string) (bool, error) {
	data = strings.ToLower(data)
	switch data {
	case "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, errors.New("syntax error: [on/off]")
	}
}
