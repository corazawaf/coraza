// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"fmt"
	"strconv"
	"time"

	"github.com/corazawaf/coraza/v3/internal/corazatypes"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
	"github.com/corazawaf/coraza/v3/types"
)

// RuleGroup is a collection of rules
// It contains all helpers required to manage the rules
// It is not concurrent safe, so it's not recommended to use it
// after compilation
type RuleGroup struct {
	rules    []Rule
	observer func(rule types.RuleMetadata)
}

// Add a rule to the collection
// Will return an error if the ID is already used
func (rg *RuleGroup) Add(rule *Rule) error {
	if rule == nil {
		// this is an ugly solution but chains should not return rules
		return nil
	}

	if shouldDoMandatoryRuleIdCheck {
		// rule id is mandatory and must be unique ID for all SecRule/SecAction.
		if rule.SecMark_ == "" { // means its SecRule/SecAction
			if rule.ID_ == 0 {
				return fmt.Errorf("rule id is missing, rule residing in file %s at line %d", rule.File_, rule.Line_)
			}
			if rg.FindByID(rule.ID_) != nil {
				return fmt.Errorf("duplicated rule id %d", rule.ID_)
			}
		}
	} else {
		// rule id is not mandatory, but if it is set, it must be unique ID
		if rule.ID_ != 0 && rg.FindByID(rule.ID_) != nil {
			return fmt.Errorf("duplicated rule id %d", rule.ID_)
		}
	}

	// Phases inferred from the variables are set by Rule.AddVariable
	rule.set(rule.Phase_)

	rg.rules = append(rg.rules, *rule)

	if rg.observer != nil {
		rg.observer(rule)
	}

	return nil
}

// SetObserver assigns the observer function to the group.
func (rg *RuleGroup) SetObserver(observer func(rule types.RuleMetadata)) {
	rg.observer = observer
}

// GetRules returns the slice of rules,
func (rg *RuleGroup) GetRules() []Rule {
	return rg.rules
}

// FindByID return a Rule with the requested Id.
// A SecMarker and the landing point of a removed rule are not rules and are never returned.
func (rg *RuleGroup) FindByID(id int) *Rule {
	for i, r := range rg.rules {
		if r.ID_ == id && r.SecMark_ == "" {
			return &rg.rules[i]
		}
	}
	return nil
}

// DiscardPendingChain removes the last rule from the group when its chain is
// still open, that is when the last link has HasChain set but no Chain yet.
// Called when a chain-member parse fails so the partial chain is not left in
// the rule graph. A complete chain is left untouched.
func (rg *RuleGroup) DiscardPendingChain() {
	last := len(rg.rules) - 1
	if last < 0 {
		return
	}
	tail := &rg.rules[last]
	for tail.Chain != nil {
		tail = tail.Chain
	}
	if tail.HasChain {
		rg.rules = rg.rules[:last]
	}
}

// DeleteByID removes a rule by its ID
func (rg *RuleGroup) DeleteByID(id int) {
	removed := false
	rg.remove(func(r *Rule) bool {
		// Only the first one: ids are unique, except for rules without an id.
		if removed || r.ID_ != id {
			return false
		}
		removed = true
		return true
	})
}

// DeleteByRange removes rules by their ID in a range
func (rg *RuleGroup) DeleteByRange(start, end int) {
	rg.remove(func(r *Rule) bool {
		return r.ID_ >= start && r.ID_ <= end
	})
}

// DeleteByMsg deletes rules with the given message.
// Rules without a msg action are kept.
func (rg *RuleGroup) DeleteByMsg(msg string) {
	rg.remove(func(r *Rule) bool {
		return r.Msg != nil && r.Msg.String() == msg
	})
}

// DeleteByTag deletes rules with the given tag.
func (rg *RuleGroup) DeleteByTag(tag string) {
	rg.remove(func(r *Rule) bool {
		return utils.InSlice(tag, r.Tags_)
	})
}

// remove takes the rules selected by selected out of the group. A SecMarker is never
// removed. A removed rule that has an id leaves a landing point, see landingPoint.
func (rg *RuleGroup) remove(selected func(r *Rule) bool) {
	kept := make([]Rule, 0, len(rg.rules))
	for i := range rg.rules {
		r := &rg.rules[i]
		switch {
		case r.SecMark_ != "" || !selected(r):
			kept = append(kept, *r)
		case r.ID_ != noID:
			kept = append(kept, landingPoint(r))
		}
	}
	rg.rules = kept
}

// removedRulePhase is the phase of a landing point. No phase is evaluated with it,
// so the phase check in Eval passes over a landing point without evaluating it.
const removedRulePhase types.RulePhase = -1

// landingPoint returns the entry that takes the place of the removed rule r, so that
// a skipAfter naming r's id still ends where r was. Without it the skip would never find
// its target and would pass over every remaining rule of the phase. The entry is a
// marker named after r's id: Eval already matches the skipAfter target against marker
// names before any phase check, and neither a removal nor an update by id reaches a
// marker. Its phase is never evaluated, so outside a skip Eval passes over it at the
// phase check. A rule without an id cannot be a skipAfter target and needs none.
func landingPoint(r *Rule) Rule {
	lp := NewRule()
	lp.SecMark_ = strconv.Itoa(r.ID_)
	lp.Phase_ = removedRulePhase
	lp.File_ = r.File_
	lp.Line_ = r.Line_
	return *lp
}

// Count returns the count of rules. The landing points left by removed rules are not rules.
func (rg *RuleGroup) Count() int {
	count := 0
	for i := range rg.rules {
		if rg.rules[i].Phase_ != removedRulePhase {
			count++
		}
	}
	return count
}

// Eval rules for the specified phase, between 1 and 5
// Rules are evaluated in syntactic order and the evaluation finishes
// as soon as an interruption has been triggered (except in the logging phase),
// or as soon as a rule turns the rule engine off with ctl:ruleEngine=Off
// (in every phase, logging included).
// Returns true if transaction is disrupted
func (rg *RuleGroup) Eval(phase types.RulePhase, tx *Transaction) bool {
	tx.DebugLogger().Debug().
		Int("phase", int(phase)).
		Msg("Evaluating phase")

	tx.lastPhase = phase
	usedRules := 0
	now := time.Now()
	ts := now.UnixNano()
	tx.refreshTimeVariables(now)
	// The previous phase emptied the cache when it ended, see below.
	transformationCache := tx.transformationCache
	tx.variables.transformationCacheBytes = 0
	// The logging phase always runs, as in ModSecurity: an allow issued in an
	// earlier phase skips the remaining request and response phases, not this one.
	// An allow issued by a logging phase rule still stops the rest of the phase.
	if phase == types.PhaseLogging && tx.AllowType != corazatypes.AllowTypeUnset {
		tx.DebugLogger().Debug().
			Msg("Evaluating logging phase despite allow action")
		tx.AllowType = corazatypes.AllowTypeUnset
	}
	// stoppedAt is the index of the first rule a break below leaves unvisited.
	stoppedAt := len(rg.rules)
RulesLoop:
	for i := range rg.rules {
		r := &rg.rules[i]
		// if there is already an interruption and the phase isn't logging
		// we break the loop
		if tx.IsInterrupted() && phase != types.PhaseLogging {
			stoppedAt = i
			break RulesLoop
		}
		// With multiphase evaluation, r may be a later phase rule that runs early
		// here, for the variables that are ready (see runsEarly).
		early := r.runsEarly(phase)
		// The target is a SecMarker or a rule id; check it before the phase and removal filters
		if tx.SkipAfter != "" {
			if r.SecMark_ == tx.SkipAfter || (r.ID_ != noID && r.LogID_ == tx.SkipAfter) {
				tx.SkipAfter = ""
			} else {
				tx.DebugLogger().Debug().
					Int("rule_id", r.ID_).
					Str("skip_after", tx.SkipAfter).
					Str("secmarker", r.SecMark_).
					Msg("Skipping rule because of SkipAfter")
			}
			// The target is skipped too.
			if early {
				tx.markMissed(r, phase)
			}
			continue
		}
		// Rules with phase 0 will always run
		if r.Phase_ != 0 && r.Phase_ != phase && !early {
			continue
		}

		// A skip counts the rules of this phase; a rule running early is not one of them.
		if tx.Skip > 0 && !early {
			// A SecMarker is not a rule: it is passed over without using up the skip count
			if r.SecMark_ == "" {
				tx.Skip--
			}
			// Skipping rule
			continue
		}
		switch tx.AllowType {
		case corazatypes.AllowTypeUnset:
			// No action needed
		case corazatypes.AllowTypePhase:
			// Allow phase requires skipping all rules of the current phase.
			// It is done by breaking the loop and resetting AllowType for the next phase right after the loop.
			tx.DebugLogger().Debug().
				Int("phase", int(phase)).
				Msg("Skipping phase because of allow phase action")
			stoppedAt = i
			break RulesLoop
		case corazatypes.AllowTypeRequest:
			// Allow request requires skipping all rules of any request phase.
			// It is done by breaking the loop only if in a request phase (1 or 2)
			// and resetting AllowType once the request phases are over (after request body phase)
			tx.DebugLogger().Debug().
				Int("phase", int(phase)).
				Msg("Skipping phase because of allow request action")
			if phase == types.PhaseRequestHeaders {
				// tx.AllowType is not resetted because another request phase might be called
				stoppedAt = i
				break RulesLoop
			}
			if phase == types.PhaseRequestBody {
				// // tx.AllowType is resetted, currently PhaseRequestBody is the last request phase
				tx.AllowType = corazatypes.AllowTypeUnset
				stoppedAt = i
				break RulesLoop
			}
		case corazatypes.AllowTypeAll:
			// A plain allow skips phases 1 to 4 but not the logging phase (see above).
			// Multiphase evaluation can run a logging phase rule here, in an earlier phase
			// where its variables are ready, and does not evaluate those variables again
			// in phase 5. So keep looking for such rules and skip only the others.
			if !multiphaseEvaluation || phase == types.PhaseLogging {
				break RulesLoop
			}
			if r.Phase_ != types.PhaseLogging {
				if early {
					tx.markMissed(r, phase)
				}
				continue RulesLoop
			}
		}

		// we skip the rule in case it's in the excluded list. Checked after skip handling,
		// so a removed rule still counts for skip. ID 0 names no rule (markers and id-less
		// rules share it), and removing a marker would leave a skipAfter without its end.
		if r.ID_ != noID {
			if _, skip := tx.ruleRemoveByID[r.ID_]; skip {
				tx.DebugLogger().Debug().
					Int("rule_id", r.ID_).
					Msg("Skipping rule")
				continue RulesLoop
			}
			for _, rng := range tx.ruleRemoveByIDRanges {
				if r.ID_ >= rng[0] && r.ID_ <= rng[1] {
					tx.DebugLogger().Debug().
						Int("rule_id", r.ID_).
						Msg("Skipping rule")
					continue RulesLoop
				}
			}
		}

		// Reset matched_vars only when the previous rule actually populated it.
		// In typical CRS evaluation most rules don't match, so this avoids
		// iterating an empty map on every rule.
		if tx.variables.matchedVars.Len() > 0 {
			tx.variables.matchedVars.Reset()
		}

		// Past the switch above, a plain allow in phases 1 to 4 means r is a logging phase rule
		// that multiphase evaluation runs early. As in phase 5, it must not change how the
		// allowed request is handled: it keeps the plain allow and cannot interrupt.
		earlyLoggingAfterAllow := multiphaseEvaluation &&
			tx.AllowType == corazatypes.AllowTypeAll && phase != types.PhaseLogging

		r.Evaluate(phase, tx, transformationCache)
		if earlyLoggingAfterAllow {
			tx.AllowType = corazatypes.AllowTypeAll
			tx.interruption = nil
		}
		tx.Capture = false // we reset captures
		usedRules++

		// ctl:ruleEngine=Off is final for the transaction: once the rule that set it has
		// been processed, no further rule or chain link is evaluated, as in ModSecurity v2.
		// The rest of that rule's own actions still run. Rule.doEvaluate stops its chain,
		// here we break the loop for the current phase, and Process* methods skip later phases.
		// Only a rule can turn the engine off, and Eval is never entered with the engine off,
		// so checking after each evaluated rule is enough.
		if tx.IsRuleEngineOff() {
			tx.DebugLogger().Debug().
				Int("phase", int(phase)).
				Int("rule_id", r.ID_).
				Msg("Rule engine turned off by this rule, skipping the remaining rules")
			break RulesLoop
		}
	}
	// Rules left unvisited by an allow or an interruption did not run early either.
	if multiphaseEvaluation {
		for i := stoppedAt; i < len(rg.rules); i++ {
			if r := &rg.rules[i]; r.runsEarly(phase) {
				tx.markMissed(r, phase)
			}
		}
	}
	tx.DebugLogger().Debug().
		Int("phase", int(phase)).
		Msg("Finished phase")

	// Reset AllowType if meant to allow only this specific phase. It is particuarly needed
	// to reset it at this point, in case of an allow:phase action enforced by the last rule of the phase.
	// In this case, allow:phase must not have any impact on the next phase.
	if tx.AllowType == corazatypes.AllowTypePhase {
		tx.AllowType = corazatypes.AllowTypeUnset
	}
	// Reset Skip counter at the end of each phase. Skip actions work only within the current processing phase
	tx.Skip = 0
	// Same for skipAfter: a marker not reached in this phase must not skip later phases
	tx.SkipAfter = ""

	// The cache is only valid within a phase, and its entries keep every transformed
	// value alive. Empty it now rather than when the next phase starts: a connector
	// waits for the upstream between the request and the response phases, and with
	// many arguments (a large JSON body under CRS) the entries can weigh far more
	// than the request itself. Deleting the entries keeps the map's table, which is
	// what makes reusing it cheap; past a size that only such requests reach, drop
	// the map instead so the table goes too.
	if len(transformationCache) > maxRetainedTransformationCacheEntries {
		tx.transformationCache = map[transformationKey]transformationValue{}
	} else {
		for k := range transformationCache {
			delete(transformationCache, k)
		}
	}

	tx.stopWatches[phase] = time.Now().UnixNano() - ts
	return tx.IsInterrupted()
}

// NewRuleGroup creates an empty RuleGroup that
// can be attached to a WAF instance
// You might use this function to replace the rules
// and "reload" the WAF
func NewRuleGroup() RuleGroup {
	return RuleGroup{}
}

// maxRetainedTransformationCacheEntries is the size past which a phase's
// transformation cache is dropped rather than emptied in place.
const maxRetainedTransformationCacheEntries = 8192

type transformationKey struct {
	// TODO(anuraaga): This is a big hack to support performance on TinyGo. TinyGo
	// cannot efficiently compute a hashcode for a struct if it has embedded non-fixed
	// size fields, for example string as we'd prefer to use here. A pointer is usable:
	// the pointer stored here keeps the value's memory alive, so the same pointer and
	// length can never come back with different content. The opposite case, different
	// pointers with the same content, only costs a duplicate entry, and is rare because
	// collections hold their values throughout the phase.
	//
	// The identity is the value itself (data pointer + length), not the argument's key
	// and position: collections backed by a map return FindAll() results in Go map
	// iteration order, so an argument's position is not stable from one rule to the
	// next within a phase. Variables that get a fresh string on every lookup would only
	// leave entries behind, see transformationCacheable.
	argValue          *byte
	argValueLen       int
	transformationsID int
}

type transformationValue struct {
	arg  string
	errs []error
}
