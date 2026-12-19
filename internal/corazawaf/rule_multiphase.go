// Copyright 2023 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Multiphase evaluation (coraza.rule.multiphase_evaluation build tag) allows
// rule variables to be evaluated in the earliest phase they become available,
// rather than waiting for the phase the rule is defined in.
//
// Known limitations:
//
// Flow actions (skip, skipAfter) and allow:phase behave differently under
// multiphase evaluation because rules from different defined phases share
// the same evaluation loop. See RuleGroup.Eval for the allow/skip handling
// and allow.go (internal/actions) for the allow variants.
//
// See https://github.com/corazawaf/coraza/issues/804 and
// https://gist.github.com/M4tteoP/57001a5066f2f76c9f99c6dc3e9bf4af for context.

package corazawaf

import (
	"strings"

	"github.com/corazawaf/coraza/v3/internal/corazatypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

type inferredPhases byte

func (p *inferredPhases) has(phase types.RulePhase) bool {
	return (*p & (1 << phase)) != 0
}

// hasOrMinor returns true if the phase is set or any phase before it
// E.g.
// inferredPhases = 00000010 (types.PhaseRequestHeaders)
// hasOrMinor(types.PhaseRequestBody) performs:
// 00000010 & 00000001
// 00000010 & 00000010
// 00000010 & 00000100
// If any of the them is true, it returns true and stops iterating
func (p *inferredPhases) hasOrMinor(phase types.RulePhase) bool {
	for i := 1; i <= int(phase); i++ {
		if (*p & (1 << i)) != 0 {
			return true
		}
	}
	return false
}

func (p *inferredPhases) set(phase types.RulePhase) {
	*p |= 1 << phase
}

// minPhase returns the earliest phase a variable may be populated.
// NOTE: variables.Args and variables.ArgsNames should ideally be evaluated
// both in phase 1 and 2, but rules can set state in the transaction, e.g. a
// counter, which prevents evaluating any variable multiple times.
func minPhase(v variables.RuleVariable) types.RulePhase {
	switch v {
	case variables.ResponseContentType:
		return types.PhaseResponseHeaders
	case variables.UniqueID:
		return types.PhaseRequestHeaders
	case variables.Time, variables.TimeDay, variables.TimeEpoch, variables.TimeHour,
		variables.TimeMin, variables.TimeMon, variables.TimeSec, variables.TimeWday,
		variables.TimeYear:
		// The value changes between phases, so the rule runs in its own phase.
		return types.PhaseUnknown
	case variables.ArgsCombinedSize:
		// Grows between headers and body and cannot be split per phase: read it in the rule's phase.
		return types.PhaseUnknown
	case variables.AuthType:
		return types.PhaseRequestHeaders
	case variables.PathInfo:
		return types.PhaseRequestHeaders
	case variables.FullRequest:
		return types.PhaseRequestBody
	case variables.FilesCombinedSize:
		return types.PhaseRequestBody
	case variables.FullRequestLength:
		return types.PhaseRequestBody
	case variables.InboundDataError:
		// Not populated by Coraza
		return types.PhaseRequestBody
	case variables.MatchedVar:
		// MatchedVar is only for logging, not evaluation
		return types.PhaseUnknown
	case variables.MatchedVarName:
		// MatchedVar is only for logging, not evaluation
		return types.PhaseUnknown
	// MultipartBoundaryWhitespace kept for compatibility
	case variables.MultipartDataAfter:
		// Not populated by Coraza
		return types.PhaseRequestBody
	case variables.MultipartDuplicatePartHeader:
		return types.PhaseRequestBody
	case variables.MultipartInvalidQuoting:
		return types.PhaseRequestBody
	case variables.OutboundDataError:
		return types.PhaseResponseBody
	case variables.QueryString:
		return types.PhaseRequestHeaders
	case variables.RemoteAddr:
		return types.PhaseRequestHeaders
	case variables.RemoteHost:
		return types.PhaseRequestHeaders
	case variables.RemotePort:
		return types.PhaseRequestHeaders
	case variables.ReqbodyError:
		return types.PhaseRequestBody
	case variables.ReqbodyErrorMsg:
		return types.PhaseRequestBody
	case variables.ReqbodyProcessorError:
		return types.PhaseRequestBody
	case variables.ReqbodyProcessorErrorMsg:
		return types.PhaseRequestBody
	case variables.ReqbodyProcessor:
		// Configuration of Coraza itself, though shouldn't be used in phases
		return types.PhaseUnknown
	case variables.RequestBasename:
		return types.PhaseRequestHeaders
	case variables.RequestBody:
		return types.PhaseRequestBody
	case variables.RequestBodyLength:
		return types.PhaseRequestBody
	case variables.RequestFilename:
		return types.PhaseRequestHeaders
	case variables.RequestLine:
		return types.PhaseRequestHeaders
	case variables.RequestMethod:
		return types.PhaseRequestHeaders
	case variables.RequestProtocol:
		return types.PhaseRequestHeaders
	case variables.RequestURI:
		return types.PhaseRequestHeaders
	case variables.RequestURIRaw:
		return types.PhaseRequestHeaders
	case variables.ResponseBody:
		return types.PhaseResponseBody
	case variables.ResponseContentLength:
		return types.PhaseResponseBody
	case variables.ResponseProtocol:
		return types.PhaseResponseHeaders
	case variables.ResponseStatus:
		return types.PhaseResponseHeaders
	case variables.ServerAddr:
		// Configuration of the server itself
		return types.PhaseRequestHeaders
	case variables.ServerName:
		// Configuration of the server itself
		return types.PhaseRequestHeaders
	case variables.ServerPort:
		// Configuration of the server itself
		return types.PhaseRequestHeaders
	case variables.HighestSeverity:
		// Result of matching, not used in phaes
		return types.PhaseUnknown
	case variables.StatusLine:
		return types.PhaseResponseHeaders
	case variables.Duration:
		// If used in matching, would need to be defined for multiple inferredPhases to make sense
		return types.PhaseUnknown
	case variables.ResponseHeadersNames:
		return types.PhaseResponseHeaders
	case variables.RequestHeadersNames:
		return types.PhaseRequestHeaders
	case variables.Args:
		// Updated between headers and body
		return types.PhaseRequestBody
	case variables.ArgsGet:
		return types.PhaseRequestHeaders
	case variables.ArgsPost:
		return types.PhaseRequestBody
	case variables.ArgsPath:
		// Filled by @restpath or the integrator in any phase: no phase to infer, like TX.
		return types.PhaseUnknown
	case variables.FilesSizes:
		return types.PhaseRequestBody
	case variables.FilesNames:
		return types.PhaseRequestBody
	case variables.FilesTmpContent:
		// Not populated by Coraza
		return types.PhaseRequestBody
	case variables.MultipartFilename:
		return types.PhaseRequestBody
	case variables.MultipartFilenameCharset:
		return types.PhaseRequestBody
	case variables.MultipartFilenameLanguage:
		return types.PhaseRequestBody
	case variables.MultipartName:
		return types.PhaseRequestBody
	case variables.MatchedVarsNames:
		// Result of execution, not used in inferredPhases
		return types.PhaseUnknown
	case variables.MatchedVars:
		// Result of execution, not used in inferredPhases
		return types.PhaseUnknown
	case variables.Files:
		return types.PhaseRequestBody
	case variables.RequestCookies:
		return types.PhaseRequestHeaders
	case variables.RequestHeaders:
		return types.PhaseRequestHeaders
	case variables.ResponseHeaders:
		return types.PhaseResponseHeaders
	case variables.Geo:
		// Filled by @geoLookup when its rule runs, in any phase: no phase to infer, like TX.
		return types.PhaseUnknown
	case variables.RequestCookiesNames:
		return types.PhaseRequestHeaders
	case variables.FilesTmpNames:
		return types.PhaseRequestBody
	case variables.ArgsNames:
		// Updated between headers and body
		return types.PhaseRequestBody
	case variables.ArgsGetNames:
		return types.PhaseRequestHeaders
	case variables.ArgsPostNames:
		return types.PhaseRequestBody
	case variables.TX:
		return types.PhaseUnknown
	case variables.Rule:
		// Shouldn't be used in phases
		return types.PhaseUnknown
	case variables.JSON:
		return types.PhaseRequestBody
	case variables.Env:
		// Written by setenv in any phase, like TX by setvar.
		return types.PhaseUnknown
	case variables.UrlencodedError:
		return types.PhaseRequestHeaders
	case variables.URIParseError:
		return types.PhaseRequestHeaders
	case variables.ResponseArgs:
		return types.PhaseResponseBody
	case variables.ResponseXML:
		return types.PhaseResponseBody
	case variables.RequestXML:
		return types.PhaseRequestBody
	case variables.XML:
		return types.PhaseRequestBody
	case variables.MultipartPartHeaders:
		return types.PhaseRequestBody
	}

	return types.PhaseUnknown
}

// minPhaseForRule is minPhase, except that a counted ARGS or ARGS_NAMES is not
// deferred past the rule's own phase, as in the default build.
func minPhaseForRule(v variables.RuleVariable, rulePhase types.RulePhase) types.RulePhase {
	min := minPhase(v)
	if (v == variables.Args || v == variables.ArgsNames) && rulePhase < min {
		return rulePhase
	}
	return min
}

// AddMacroVariables records the phase in which the variables read by the macros in data
// are ready, so a rule is not anticipated before them. TX in an action is ignored (CRS relies
// on anticipation there); TX in an operator argument has no known phase.
func (r *Rule) AddMacroVariables(data string, operatorArg bool) {
	if !multiphaseEvaluation {
		return
	}
	for {
		_, rest, ok := strings.Cut(data, "%{")
		if !ok {
			return
		}
		name, rest, ok := strings.Cut(rest, "}")
		if !ok {
			return
		}
		data = rest
		name, _, _ = strings.Cut(name, ".")
		v, err := variables.Parse(strings.TrimSpace(name))
		if err != nil {
			continue
		}
		phase := types.PhaseLogging
		switch v {
		case variables.Rule, variables.MatchedVar, variables.MatchedVarName, variables.MatchedVars, variables.MatchedVarsNames:
			continue
		case variables.TX:
			if !operatorArg {
				continue
			}
		case variables.ArgsCombinedSize:
			phase = types.PhaseRequestBody
		default:
			if mp := minPhase(v); mp != types.PhaseUnknown {
				phase = mp
			}
		}
		if phase > r.macroMinPhase {
			r.macroMinPhase = phase
		}
	}
}

// ComputeChainMinPhase sets chainMinPhase, the minimum phase among all the rules in which the
// chained rule may match. We evaluate the min possible phase for each rule in the chain and we take
// the minimum in common.
// The parser calls it every time a rule is appended to the chain, so the value is final once the
// chain is complete. Rules are shared by all transactions of a WAF and must not be mutated during
// evaluation.
func (r *Rule) ComputeChainMinPhase() {
	if r.ParentID_ == 0 && r.HasChain {
		r.chainMinPhase = types.PhaseUnknown
		// A chain that sets TX itself (setvar in an earlier link) may read it in the phase it matches.
		setsVar := hasSetvarAction(r)
		for c := r.Chain; c != nil; c = c.Chain {
			c.chainPhase = r.Phase_
			singleChainedRuleMinPhase := types.PhaseUnknown
			onlyUnknown := len(c.variables) > 0
			for _, v := range c.variables {
				min := minPhaseForRule(v.Variable, r.Phase_)
				if min == types.PhaseUnknown {
					if isMatchedVariable(v.Variable) {
						onlyUnknown = false
					}
					continue
				}
				onlyUnknown = false
				if singleChainedRuleMinPhase == types.PhaseUnknown || min < singleChainedRuleMinPhase {
					singleChainedRuleMinPhase = min
				}
			}
			if onlyUnknown && !setsVar {
				// No variable of the link has a known phase (e.g. TX): wait for the rule's own phase.
				singleChainedRuleMinPhase = r.Phase_
			}
			if c.operator == nil {
				// A SecAction link has nothing to evaluate early: run the whole chain only in its own phase.
				singleChainedRuleMinPhase = r.Phase_
			}
			if r.chainMinPhase == types.PhaseUnknown || singleChainedRuleMinPhase > r.chainMinPhase {
				r.chainMinPhase = singleChainedRuleMinPhase
			}
			setsVar = setsVar || hasSetvarAction(c)
		}
		// The chain can not match before the macros of its rules can be expanded,
		// but never later than the phase of the rule.
		for c := r; c != nil; c = c.Chain {
			if macroMinPhase := min(c.macroMinPhase, r.Phase_); macroMinPhase > r.chainMinPhase {
				r.chainMinPhase = macroMinPhase
			}
		}
		// A chain is never evaluated after its own phase (rulegroup enforces phase <= r.Phase_
		// for chained rules), so it cannot be ready later than that either.
		if r.Phase_ != 0 && r.chainMinPhase > r.Phase_ {
			r.chainMinPhase = r.Phase_
		}
	}
}

// hasSetvarAction reports whether r has a setvar action.
func hasSetvarAction(r *Rule) bool {
	for _, a := range r.actions {
		if a.Name == "setvar" {
			return true
		}
	}
	return false
}

// isMatchedVariable reports whether v is one of the variables written by the match itself.
func isMatchedVariable(v variables.RuleVariable) bool {
	switch v {
	case variables.MatchedVar, variables.MatchedVars, variables.MatchedVarName, variables.MatchedVarsNames:
		return true
	}
	return false
}

// startsChainWithoutID reports whether r, a top-level rule, starts a chain and has no id.
// isMultiphaseDoubleEvaluation finds earlier matches by ID and cannot tell those of such a chain
// apart, so the chain is evaluated in its own phase only.
func (r *Rule) startsChainWithoutID() bool {
	return r.HasChain && r.ID_ == noID
}

// runsEarly reports whether multiphase evaluation runs r in phase, an earlier
// phase than its own, for the variables that are ready there. A chain runs in
// every phase from its minimal matchable phase up to its own; a rule acting
// relative to its phase (allow, skip, skipAfter) runs only in its own phase.
func (r *Rule) runsEarly(phase types.RulePhase) bool {
	if !multiphaseEvaluation || r.Phase_ == 0 || r.Phase_ == phase {
		return false
	}
	return !r.phaseBound &&
		!r.startsChainWithoutID() &&
		(r.HasChain || r.has(phase)) &&
		(!r.HasChain || phase >= r.chainMinPhase) &&
		(!r.HasChain || r.hasOrMinor(phase) || r.withPhaseUnknownVariable) &&
		(!r.HasChain || phase <= r.Phase_)
}

// markMissed records that r did not run early in phase. A rule whose own phase
// will not run (after an interruption, or an allow covering that phase) needs
// no record; the logging phase always runs.
func (tx *Transaction) markMissed(r *Rule, phase types.RulePhase) {
	if r.Phase_ != types.PhaseLogging {
		if tx.IsInterrupted() || tx.AllowType == corazatypes.AllowTypeAll {
			return
		}
		if tx.AllowType == corazatypes.AllowTypeRequest && r.Phase_ <= types.PhaseRequestBody {
			return
		}
	}
	if tx.multiphaseMissed == nil {
		tx.multiphaseMissed = map[*Rule]uint8{}
	}
	tx.multiphaseMissed[r] |= 1 << phase
}

func multiphaseSkipVariable(tx *Transaction, r *Rule, variable variables.RuleVariable, phase types.RulePhase, isChainLink bool) bool {
	if r.phaseBound {
		// Never evaluated in an earlier phase, so every variable is read in the rule's own phase.
		return false
	}
	if !isChainLink && r.startsChainWithoutID() {
		return false
	}
	definedPhase := r.Phase_
	if r.chainPhase != types.PhaseUnknown {
		definedPhase = r.chainPhase
	}
	// A chain starts before its later variables are populated: skip them until their own phase.
	if phase < definedPhase && phase < minPhase(variable) {
		return true
	}
	if !isChainLink && (!r.HasChain || phase >= r.chainMinPhase) {
		min := minPhaseForRule(variable, r.Phase_)
		// A target is not evaluated before the variables its macros read are ready.
		if min < r.macroMinPhase && min < r.Phase_ {
			min = r.Phase_
		}
		// When multiphase evaluation is enabled, any variable is evaluated at its
		// earliest possible phase, so we make sure to skip in other phases.
		// Only rules without a chain are evaluated once, in the variable's min phase.
		// Chain starters run in every phase from chainMinPhase, as chained targets may fill later.
		if min != types.PhaseUnknown && !r.HasChain && min != phase {
			// A rule passed over in the variable's phase reads it in its own phase.
			return phase != r.Phase_ || min > phase || tx.multiphaseMissed[r]&(1<<min) == 0
		} else if !r.HasChain && min == types.PhaseUnknown {
			// No inferred phase (e.g. TX, ARGS_PATH): read once, in the rule's own phase.
			// The last link of a chain without id has no phase and is evaluated with its chain.
			if r.Phase_ != types.PhaseUnknown && phase != r.Phase_ {
				return true
			}
		}
	} else if r.HasChain && phase < r.chainMinPhase {
		// When multiphase evaluation is enabled, if the variable is available but the whole chain is not,
		// we don't evaluate the rule yet.
		return true
	}
	return false
}

// levelValue identifies a matched value inside a chain. Variable, key and value all have
// to be equal: the same value under a different key (e.g. two different TX entries both
// set to "1") is not the same match.
type levelValue struct {
	level    int
	variable variables.RuleVariable
	key      string
	value    string
}

func levelValueOf(md types.MatchData) levelValue {
	return levelValue{md.ChainLevel(), md.Variable(), md.Key(), md.Value()}
}

// multiphaseMatches holds the values matched during one evaluation of a rule and its
// chain, and what the earlier matches of that chain are compared against, built once
// per evaluation rather than once per matched value.
type multiphaseMatches struct {
	// values are the values matched so far in this evaluation, by every link.
	values []types.MatchData
	// scanned is how many of values the fields below account for.
	scanned int
	// depth is the highest chain level among the scanned values.
	depth int
	// id is the chain id the earlier matches in prior were collected for.
	id int
	// seen is how many of tx.matchedRules were looked at for prior.
	seen  int
	prior []priorChainMatch
}

// priorChainMatch is an earlier match of the chain being evaluated.
type priorChainMatch struct {
	depth  int
	values map[levelValue]struct{}
	// shared is, per chain level, the first scanned value of this evaluation that
	// this earlier match also matched.
	shared []types.MatchData
}

// sync brings prior up to date with the matches of the chain id recorded in tx, and
// accounts for the values appended since the last call.
func (m *multiphaseMatches) sync(tx *Transaction, id int) {
	if m.id != id || m.seen > len(tx.matchedRules) {
		m.id, m.seen, m.prior = id, 0, nil
	}
	for _, matchedRule := range tx.matchedRules[m.seen:] {
		if matchedRule.Rule().ID() != id {
			continue
		}
		p := priorChainMatch{
			depth:  matchedChainDepth(matchedRule.MatchedDatas()),
			values: make(map[levelValue]struct{}, len(matchedRule.MatchedDatas())),
		}
		for _, md := range matchedRule.MatchedDatas() {
			p.values[levelValueOf(md)] = struct{}{}
		}
		for _, md := range m.values[:m.scanned] {
			p.add(md)
		}
		m.prior = append(m.prior, p)
	}
	m.seen = len(tx.matchedRules)
	for _, md := range m.values[m.scanned:] {
		if l := md.ChainLevel(); l > m.depth {
			m.depth = l
		}
		for i := range m.prior {
			m.prior[i].add(md)
		}
	}
	m.scanned = len(m.values)
}

// add records md as the shared value of its level if it is the first one this match has.
func (p *priorChainMatch) add(md types.MatchData) {
	lv := levelValueOf(md)
	if lv.level < 0 {
		return
	}
	if lv.level < len(p.shared) && p.shared[lv.level] != nil {
		return
	}
	if _, ok := p.values[lv]; !ok {
		return
	}
	for len(p.shared) <= lv.level {
		p.shared = append(p.shared, nil)
	}
	p.shared[lv.level] = md
}

// isMultiphaseDoubleEvaluation checks if the rule already matched against the same variables.
// It avoids running more then once the relative actions (e.g. avoids incrementing the anomaly score twice).
// Currently, it is intended for chained matches because the same variables are evaluated multiple times and not
// constained to the min phase. If the same match is found, the actions of the most inner rule are skipped and the match
// is not added to matchedValues (nor to the values of this evaluation)
func isMultiphaseDoubleEvaluation(tx *Transaction, phase types.RulePhase, r *Rule, matches *multiphaseMatches, mr types.MatchData) bool {
	// noID is not a parent to look for: it is the ParentID_ of every rule that is not chained,
	// and the ID of every matched rule that has no id. Return before any work proportional
	// to the values matched so far, which every match of an unchained rule would pay.
	if r.ParentID_ == noID {
		matches.values = append(matches.values, mr)
		return false
	}
	// Each earlier value is accounted for once per evaluation, and mr is checked against
	// it below in O(1) per earlier match of the chain.
	matches.sync(tx, r.ParentID_)
	mrValue := levelValueOf(mr)
	depth := max(matches.depth, mrValue.level)
	for _, p := range matches.prior {
		if p.depth != depth {
			continue
		}
		// A chain is one value per level, and every combination exists, so a new chain
		// already matched when, at each level, some value of this evaluation matched before.
		complete := true
		for l := 0; l <= depth; l++ {
			if l < len(p.shared) && p.shared[l] != nil {
				continue
			}
			if l == mrValue.level {
				if _, ok := p.values[mrValue]; ok {
					continue
				}
			}
			complete = false
			break
		}
		if !complete {
			continue
		}
		// The chained values already matched: skip the actions to avoid running them twice.
		if logEvent := tx.DebugLogger().Debug(); logEvent.IsEnabled() {
			var res strings.Builder
			for l := 0; l <= depth; l++ {
				if l != 0 {
					res.WriteString(" - ")
				}
				if l < len(p.shared) && p.shared[l] != nil {
					res.WriteString(p.shared[l].Variable().Name())
				} else {
					res.WriteString(mr.Variable().Name())
				}
			}
			rid := r.ID_
			if rid == 0 {
				rid = r.ParentID_
			}
			logEvent.Int("rule_id", rid).Int("phase", int(phase)).
				Str("matched chain", res.String()).Msg("Chain already matched, skipping actions enforcement")
		}
		return true
	}
	matches.values = append(matches.values, mr)
	return false
}

// isMultiphaseMatchedChainValue reports whether an outer rule of a chain (first or middle) matched a value that is
// already part of a chain stored in an earlier phase. Its actions are not run again, otherwise they would overwrite
// what the last rule of the chain set.
func isMultiphaseMatchedChainValue(tx *Transaction, phase types.RulePhase, r *Rule, matches *multiphaseMatches, mr types.MatchData) bool {
	if !r.HasChain {
		return false
	}
	ruleID := r.ID_
	if ruleID == noID {
		ruleID = r.ParentID_
	}
	// The earlier matches' values are collected once per evaluation, not once per match.
	matches.sync(tx, ruleID)
	value := levelValueOf(mr)
	for _, p := range matches.prior {
		if _, ok := p.values[value]; ok {
			tx.DebugLogger().Debug().Int("rule_id", ruleID).Int("phase", int(phase)).
				Str("variable", mr.Variable().Name()).Msg("Chain already matched, skipping actions enforcement")
			return true
		}
	}
	return false
}

// matchedChainDepth returns the depth of a matched chain returning the lowest chain level between all the the matched values
func matchedChainDepth(datas []types.MatchData) int {
	depth := 0
	for _, matchedValue := range datas {
		if matchedValue.ChainLevel() > depth {
			depth = matchedValue.ChainLevel()
		}
	}
	return depth
}
