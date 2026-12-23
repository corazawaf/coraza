// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"slices"
	"strings"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/internal/bodyprocessors"
	"github.com/corazawaf/coraza/v3/internal/collections"
	"github.com/corazawaf/coraza/v3/internal/corazarules"
	"github.com/corazawaf/coraza/v3/internal/url"
	"github.com/corazawaf/coraza/v3/internal/variables"
	"github.com/corazawaf/coraza/v3/types"
)

// auditLogSanitize holds what the sanitize* actions asked to mask in the audit
// log and in error log lines. Names are stored lowercased: argument names are
// compared case-insensitively, and header names are case-insensitive. The
// inspected data is never changed; only copies made for the logs are masked.
type auditLogSanitize struct {
	args            map[string]struct{}
	requestHeaders  map[string]struct{}
	responseHeaders map[string]struct{}

	// errorLog masks the error log lines of the rules that match in
	// errorLogPhase. What a phase inspects does not change while its rules
	// run, so they share it until another name is added.
	errorLog      *auditLogRedactor
	errorLogPhase types.RulePhase
}

func (s *auditLogSanitize) isEmpty() bool {
	return len(s.args) == 0 && len(s.requestHeaders) == 0 && len(s.responseHeaders) == 0
}

func (s *auditLogSanitize) add(m *map[string]struct{}, name string) {
	if name == "" || hasName(*m, name) {
		return
	}
	if *m == nil {
		*m = map[string]struct{}{}
	}
	(*m)[strings.ToLower(name)] = struct{}{}
	s.errorLog = nil
}

func hasName(m map[string]struct{}, name string) bool {
	_, ok := m[strings.ToLower(name)]
	return ok
}

// hasArgName reports whether the argument name is sanitized. The JSON body
// processor flattens an array or object into one argument per element, so a
// sanitized name covers the elements below it too: json.password covers
// json.password.0.
func hasArgName(m map[string]struct{}, name string) bool {
	if len(m) == 0 {
		return false
	}
	name = strings.ToLower(name)
	if _, ok := m[name]; ok {
		return true
	}
	if !strings.HasPrefix(name, "json.") {
		return false
	}
	for parent := range m {
		if len(name) > len(parent) && name[len(parent)] == '.' && strings.HasPrefix(name, parent) {
			return true
		}
	}
	return false
}

// SanitizeArg masks every value of the named request argument in the logs.
func (tx *Transaction) SanitizeArg(name string) {
	tx.sanitize.add(&tx.sanitize.args, name)
}

// SanitizeRequestHeader masks the named request header in the logs.
func (tx *Transaction) SanitizeRequestHeader(name string) {
	tx.sanitize.add(&tx.sanitize.requestHeaders, name)
}

// SanitizeResponseHeader masks the named response header in the logs.
func (tx *Transaction) SanitizeResponseHeader(name string) {
	tx.sanitize.add(&tx.sanitize.responseHeaders, name)
}

// SanitizeMatched masks the argument, request header or response header that
// matched last. It reports false when the matched variable is none of these.
func (tx *Transaction) SanitizeMatched() bool {
	key := tx.lastMatchedKey
	if key == "" {
		return false
	}
	switch tx.lastMatchedVariable {
	case variables.Args, variables.ArgsGet, variables.ArgsPost, variables.ArgsPath,
		variables.ArgsNames, variables.ArgsGetNames, variables.ArgsPostNames:
		tx.SanitizeArg(key)
	case variables.RequestHeaders, variables.RequestHeadersNames:
		tx.SanitizeRequestHeader(key)
	case variables.ResponseHeaders, variables.ResponseHeadersNames:
		tx.SanitizeResponseHeader(key)
	default:
		return false
	}
	return true
}

// argSeparator is the separator ExtractGetArguments and the url-encoded body
// processor split on. Masking has to split pairs the same way they do, or a
// pair they parsed is not found here.
const argSeparator = '&'

// sanitizedMask replaces a sanitized value, whatever its length: a mask as long
// as the value would tell a PIN from a password.
const sanitizedMask = "**sanitized**"

// The response body has no positions to mask by, so the sanitized values are
// looked for in it. Each value is a pass over the text, so without a bound the
// request decides how long its record takes to build.
const (
	// maskSearchPasses is the number of values that are always looked for.
	// That many passes is work in proportion to the text, however long it is.
	maskSearchPasses = 16
	// maskSearchBudget is the number of bytes that may be compared in one text
	// while more values than that are looked for.
	maskSearchBudget = 32 << 20
	// maskSearchMinLength is the shortest value that is looked for. The client
	// chooses the values, and masking every occurrence of a short one, such as
	// a quote or the letter e, would blank the text around it.
	maskSearchMinLength = 4
)

// maskValues masks every occurrence of values in s. Occurrences that overlap
// or touch share one mask. Up to maskSearchPasses values cost nothing. With
// more, the work is the length of s for each value, and when that is more than
// budget, s is masked whole: a text that was not searched may hold any of the
// values.
func maskValues(s string, values []string, budget int) string {
	if s == "" || len(values) == 0 {
		return s
	}
	// Compared this way round, the work cannot overflow.
	if len(values) > maskSearchPasses && len(values) > budget/len(s) {
		return sanitizedMask
	}
	// All values are looked for in s itself, never in a mask already written.
	var covered []bool
	for _, v := range values {
		if v == "" {
			continue
		}
		for from := 0; ; {
			i := strings.Index(s[from:], v)
			if i < 0 {
				break
			}
			if covered == nil {
				covered = make([]bool, len(s))
			}
			start := from + i
			from = start + len(v)
			for j := start; j < from; j++ {
				covered[j] = true
			}
		}
	}
	if covered == nil {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		start := i
		for i < len(s) && covered[i] == covered[start] {
			i++
		}
		if covered[start] {
			b.WriteString(sanitizedMask)
		} else {
			b.WriteString(s[start:i])
		}
	}
	return b.String()
}

// sanitizeURLEncoded masks the raw value of every pair whose decoded name is
// sanitized. Pair order, separators and encoding of the other pairs are kept.
func sanitizeURLEncoded(s string, sanitized map[string]struct{}) string {
	if s == "" || len(sanitized) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i, pair := range strings.Split(s, string(argSeparator)) {
		if i > 0 {
			b.WriteByte(argSeparator)
		}
		eq := strings.IndexByte(pair, '=')
		if eq < 0 || !hasArgName(sanitized, url.QueryUnescape(pair[:eq])) {
			b.WriteString(pair)
			continue
		}
		b.WriteString(pair[:eq+1])
		b.WriteString(sanitizedMask)
	}
	return b.String()
}

// sanitizePath masks values in a path. A segment that decodes to one of the
// values is masked whole, however it is encoded. A value that is only part of
// a segment, or spans several, is masked where it appears literally, unless it
// is shorter than maskSearchMinLength.
func sanitizePath(path string, values []string) string {
	if len(values) == 0 {
		return path
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if segment == "" {
			continue
		}
		// A plus sign is literal in a path, unlike in a query string.
		decoded := url.QueryUnescape(strings.ReplaceAll(segment, "+", "%2B"))
		if slices.Contains(values, decoded) {
			segments[i] = sanitizedMask
		}
	}
	var long []string
	for _, v := range values {
		if len(v) >= maskSearchMinLength {
			long = append(long, v)
		}
	}
	return maskValues(strings.Join(segments, "/"), long, maskSearchBudget)
}

// setCookieValue returns the value of the cookie that a Set-Cookie header sets.
func setCookieValue(header string) string {
	pair, _, _ := strings.Cut(header, ";")
	_, value, _ := strings.Cut(pair, "=")
	return strings.Trim(strings.TrimSpace(value), `"`)
}

// auditLogRedactor applies the transaction's sanitize* requests to the data
// copied into the logs. Everything is masked by where it comes
// from: an argument by its position in the URI and the body, a header by its
// name, and the entry of a matched rule by the variables it takes its text
// from. Only the response body, which has no such positions, is searched for the
// values.
type auditLogRedactor struct {
	tx *Transaction
	// rawURI is the request URI and maskedURI the same with the sanitized
	// query arguments and path values masked. queryMasked and pathMasked say
	// which part of it holds one.
	rawURI      string
	maskedURI   string
	queryMasked bool
	pathMasked  bool
	// values are the sanitized values that are looked for in the response
	// body. They are collected when first needed.
	values      []string
	valuesReady bool
	// requestBodyHolds says whether REQUEST_BODY holds a sanitized value. It
	// is worked out when a rule that matched REQUEST_BODY is logged.
	requestBodyHolds   bool
	requestBodyChecked bool
	// response is the response body for the record, masked when first needed.
	response      string
	responseReady bool
}

// newAuditLogRedactor returns nil when no sanitize* action ran, so the common
// path builds the audit log exactly as before.
func (tx *Transaction) newAuditLogRedactor() *auditLogRedactor {
	if tx.sanitize.isEmpty() {
		return nil
	}
	r := &auditLogRedactor{tx: tx, rawURI: tx.variables.requestURI.Get()}
	r.maskedURI, r.pathMasked, r.queryMasked = r.maskURI(r.rawURI)
	return r
}

// maskURI masks the sanitized path values and query arguments of uri and
// reports which of the two parts it changed.
func (r *auditLogRedactor) maskURI(uri string) (masked string, pathMasked, queryMasked bool) {
	sanitized := r.tx.sanitize.args
	if len(sanitized) == 0 {
		return uri, false, false
	}
	// Only the integration knows where a path argument sits in the path, so
	// its value is looked for there.
	var pathValues []string
	for _, md := range r.tx.variables.argsPath.FindAll() {
		if v := md.Value(); v != "" && hasArgName(sanitized, md.Key()) {
			pathValues = append(pathValues, v)
		}
	}

	path, query, hasQuery := strings.Cut(uri, "?")
	masked = sanitizePath(path, pathValues)
	pathMasked = masked != path
	if hasQuery {
		maskedQuery := sanitizeURLEncoded(query, sanitized)
		queryMasked = maskedQuery != query
		masked += "?" + maskedQuery
	}
	return masked, pathMasked, queryMasked
}

// searchValues returns the values that are looked for in the response body: the sanitized arguments and headers, and the cookies
// of a sanitized Cookie or Set-Cookie header, which a body never repeats as
// the whole header.
func (r *auditLogRedactor) searchValues() []string {
	if r.valuesReady {
		return r.values
	}
	r.valuesReady = true
	tx := r.tx
	seen := map[string]struct{}{}
	add := func(v string) {
		if len(v) < maskSearchMinLength {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		r.values = append(r.values, v)
	}
	if len(tx.sanitize.args) > 0 {
		for _, md := range tx.variables.args.FindAll() {
			if hasArgName(tx.sanitize.args, md.Key()) {
				add(md.Value())
			}
		}
	}
	for name := range tx.sanitize.requestHeaders {
		for _, v := range tx.variables.requestHeaders.Get(name) {
			add(v)
		}
	}
	if hasName(tx.sanitize.requestHeaders, cookieHeader) {
		for _, md := range tx.variables.requestCookies.FindAll() {
			add(md.Value())
		}
	}
	for name := range tx.sanitize.responseHeaders {
		for _, v := range tx.variables.responseHeaders.Get(name) {
			add(v)
			if name == setCookieHeader {
				add(setCookieValue(v))
			}
		}
	}
	return r.values
}

const (
	cookieHeader    = "cookie"
	setCookieHeader = "set-cookie"
)

// maskRequestBody masks the sanitized arguments of a url-encoded or JSON body
// where they sit. When a body holds a sanitized argument that cannot be
// located, or may hold one that was not seen, it is masked whole. That is a
// JSON body that cannot be walked to its end, and a body in any other format
// that gave arguments, such as a multipart body.
func (r *auditLogRedactor) maskRequestBody(body string) string {
	sanitized := r.tx.sanitize.args
	if body == "" || len(sanitized) == 0 {
		return body
	}
	vars := &r.tx.variables
	switch vars.reqbodyProcessor.Get() {
	case "URLENCODED":
		return sanitizeURLEncoded(body, sanitized)
	case "JSON":
		masked, complete := bodyprocessors.MaskJSONValues(body, r.tx.WAF.RequestBodyJsonDepthLimit, sanitizedMask, func(key string) bool {
			return hasArgName(sanitized, key)
		})
		if !complete {
			return sanitizedMask
		}
		return masked
	case "", "RAW", "XML":
		// These give no arguments.
		return body
	}
	if vars.reqbodyError.Get() == "1" || r.tx.checkArgumentLimit(vars.argsPost) {
		return sanitizedMask
	}
	for _, md := range vars.argsPost.FindAll() {
		if hasArgName(sanitized, md.Key()) {
			return sanitizedMask
		}
	}
	return body
}

// responseBody returns the response body for the record. Nothing says where
// in it a sanitized value sits, so the values are looked for.
func (r *auditLogRedactor) responseBody() string {
	if !r.responseReady {
		r.responseReady = true
		r.response = maskValues(r.tx.variables.responseBody.Get(), r.searchValues(), maskSearchBudget)
	}
	return r.response
}

// headers masks the sanitized entries of a header copy in place. Keys of the
// copy are already lowercased by the collection.
func (r *auditLogRedactor) headers(h map[string][]string, sanitized map[string]struct{}) map[string][]string {
	for name, values := range h {
		if !hasName(sanitized, name) {
			continue
		}
		for i := range values {
			values[i] = sanitizedMask
		}
	}
	return h
}

// args returns a copy of ARGS with sanitized values masked, so the formatters
// that serialise the collection never see the original values. The copy looks
// keys up the way the collections it is made from do.
func (r *auditLogRedactor) args() *collections.ConcatKeyed {
	if len(r.tx.sanitize.args) == 0 {
		return r.tx.variables.args
	}
	newCollection := collections.NewNamedCollection
	if shouldUseCaseSensitiveNamedCollection {
		newCollection = collections.NewCaseSensitiveNamedCollection
	}
	cp := func(src *collections.NamedCollection, v variables.RuleVariable) collection.Keyed {
		dst := newCollection(v)
		for _, md := range src.FindAll() {
			value := md.Value()
			if hasArgName(r.tx.sanitize.args, md.Key()) {
				value = sanitizedMask
			}
			dst.Add(md.Key(), value)
		}
		return dst
	}
	return collections.NewConcatKeyed(
		variables.Args,
		cp(r.tx.variables.argsGet, variables.ArgsGet),
		cp(r.tx.variables.argsPost, variables.ArgsPost),
		cp(r.tx.variables.argsPath, variables.ArgsPath),
	)
}

// logMacros is implemented by Rule. It tells the redactor what the message and
// log data of a matched rule were expanded from.
type logMacros interface {
	// macroUse reports whether the message and the log data of the rule, or of
	// a link of its chain, expand any variable, and whether they expand one
	// that satisfies holds.
	macroUse(holds func(variables.RuleVariable, string) bool) (msg, data macroUse)
}

type macroUse struct {
	expands bool
	holds   bool
}

func (r *Rule) macroUse(holds func(variables.RuleVariable, string) bool) (msg, data macroUse) {
	for link := r; link != nil; link = link.Chain {
		msg.add(link.Msg, holds)
		data.add(link.LogData, holds)
	}
	return msg, data
}

func (u *macroUse) add(m macro.Macro, holds func(variables.RuleVariable, string) bool) {
	if m == nil {
		return
	}
	mv, ok := m.(interface {
		Variables(func(variables.RuleVariable, string) bool)
	})
	if !ok {
		// Another implementation of Macro does not tell what it expands.
		u.expands, u.holds = true, true
		return
	}
	mv.Variables(func(v variables.RuleVariable, key string) bool {
		u.expands = true
		u.holds = u.holds || holds(v, key)
		return !u.holds
	})
}

// matchedRule returns a copy of mr for the logs, with its URI masked and
// without text that comes from a sanitized value. The copy produces the masked
// error message as well, since that is built from these fields.
//
// The matched value of an entry is masked when the rule matched a variable
// that holds a sanitized value. Its message and log data are then masked whole
// when they expand any variable: the rule saw the value after its
// transformations and may log any part of it through a capture, so no form of
// it can be looked for in them. They are masked too, whatever the rule
// matched, when a macro names a variable that holds a sanitized value. Text
// without macros comes from the rule and stays.
//
// Every match of a rule has its own entry, so the one of an argument that is
// not sanitized stays as it is. A chain is one entry: its message is expanded
// after the last link matched, so one link that matched a sanitized value
// hides all of them.
func (r *auditLogRedactor) matchedRule(mr *corazarules.MatchedRule) *corazarules.MatchedRule {
	cp := *mr
	cp.ErrorLogRule_ = nil
	if mr.URI_ == r.rawURI {
		cp.URI_ = r.maskedURI
	} else {
		cp.URI_, _, _ = r.maskURI(mr.URI_)
	}

	chain, anyHolds := false, false
	for _, md := range mr.MatchedDatas_ {
		chain = chain || md.ChainLevel() > 0
		anyHolds = anyHolds || r.holdsSanitized(md.Variable(), md.Key())
	}
	// Without the rule, any text may be expanded from the value it matched.
	msg, data := macroUse{expands: true}, macroUse{expands: true}
	if rule, ok := mr.Macros_.(logMacros); ok {
		msg, data = rule.macroUse(r.holdsSanitized)
	}
	if !anyHolds && !msg.holds && !data.holds {
		return &cp
	}

	maskText := func(s string, masked bool) string {
		if s == "" || !masked {
			return s
		}
		return sanitizedMask
	}
	cp.MatchedDatas_ = make([]types.MatchData, len(mr.MatchedDatas_))
	for i, md := range mr.MatchedDatas_ {
		original, ok := md.(*corazarules.MatchData)
		if !ok {
			cp.MatchedDatas_[i] = md
			continue
		}
		holds := chain && anyHolds || r.holdsSanitized(original.Variable_, original.Key_)
		mdCopy := *original
		if holds {
			mdCopy.Value_ = sanitizedMask
		}
		mdCopy.Message_ = maskText(original.Message_, msg.holds || holds && msg.expands)
		mdCopy.Data_ = maskText(original.Data_, data.holds || holds && data.expands)
		cp.MatchedDatas_[i] = &mdCopy
	}
	// The rule carries the first message of its matches, as MatchRule sets it.
	cp.Message_, cp.Data_ = "", ""
	for _, md := range cp.MatchedDatas_ {
		if md.Message() != "" {
			cp.Message_, cp.Data_ = md.Message(), md.Data()
			break
		}
	}
	return &cp
}

// errorLogRule returns the copy of mr that the error log gets, or nil when no
// sanitize* action has run yet.
func (tx *Transaction) errorLogRule(mr *corazarules.MatchedRule) *corazarules.MatchedRule {
	s := &tx.sanitize
	if s.isEmpty() {
		return nil
	}
	if s.errorLog == nil || s.errorLogPhase != tx.lastPhase {
		s.errorLog, s.errorLogPhase = tx.newAuditLogRedactor(), tx.lastPhase
	}
	return s.errorLog.matchedRule(mr)
}

// holdsSanitized reports whether a matched variable is a sanitized argument or
// header, or a part of the request or response that holds one. Matches on the
// *_NAMES variables of arguments and headers carry the name, which is not
// masked.
func (r *auditLogRedactor) holdsSanitized(v variables.RuleVariable, key string) bool {
	sanitize := &r.tx.sanitize
	switch v {
	case variables.Args, variables.ArgsGet, variables.ArgsPost, variables.ArgsPath:
		return hasArgName(sanitize.args, key)
	case variables.RequestHeaders:
		return hasName(sanitize.requestHeaders, key)
	case variables.ResponseHeaders:
		return hasName(sanitize.responseHeaders, key)
	case variables.RequestCookies, variables.RequestCookiesNames:
		// The cookies are the Cookie header in parts.
		return hasName(sanitize.requestHeaders, cookieHeader)
	case variables.RequestURI, variables.RequestURIRaw, variables.RequestLine:
		return r.pathMasked || r.queryMasked
	case variables.QueryString:
		return r.queryMasked
	case variables.RequestFilename, variables.RequestBasename, variables.PathInfo:
		return r.pathMasked
	case variables.RequestBody:
		if !r.requestBodyChecked {
			r.requestBodyChecked = true
			body := r.tx.variables.requestBody.Get()
			r.requestBodyHolds = r.maskRequestBody(body) != body
		}
		return r.requestBodyHolds
	case variables.ResponseBody:
		return r.responseBody() != r.tx.variables.responseBody.Get()
	}
	return false
}
