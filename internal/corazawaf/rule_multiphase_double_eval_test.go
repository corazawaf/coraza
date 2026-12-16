// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazarules"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func md(level int, v variables.RuleVariable, val string) types.MatchData {
	return &corazarules.MatchData{Variable_: v, Value_: val, ChainLevel_: level}
}

func doubleEvalTx(parentID int, earlier []types.MatchData) *Transaction {
	tx := NewWAF().NewTransaction()
	tx.matchedRules = append(tx.matchedRules, &corazarules.MatchedRule{
		Rule_:         &Rule{RuleMetadata: corazarules.RuleMetadata{ID_: parentID}},
		MatchedDatas_: earlier,
	})
	return tx
}

// Reference: the chain by chain comparison, kept only to check the answers.
func refChains(vals []types.MatchData, depth int, building []types.MatchData, out *[][]types.MatchData) {
	final := matchedChainDepth(vals)
	for _, mv := range vals {
		if mv.ChainLevel() == depth {
			c := append(append([]types.MatchData{}, building...), mv)
			if mv.ChainLevel() == final {
				*out = append(*out, c)
				continue
			}
			refChains(vals, depth+1, c, out)
		}
	}
}

func refDouble(earlier, collective []types.MatchData) bool {
	if matchedChainDepth(earlier) != matchedChainDepth(collective) {
		return false
	}
	var a, b [][]types.MatchData
	refChains(earlier, 0, nil, &a)
	refChains(collective, 0, nil, &b)
	for _, n := range b {
		for _, m := range a {
			same := true
			for i := range n {
				if n[i].Variable() != m[i].Variable() || n[i].Value() != m[i].Value() {
					same = false
					break
				}
			}
			if same {
				return true
			}
		}
	}
	return false
}

func TestDoubleEvaluationMatchesChainComparison(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	vars := []variables.RuleVariable{variables.ArgsGet, variables.ArgsPost}
	gen := func(depth int) []types.MatchData {
		var out []types.MatchData
		for n := rnd.Intn(7); n > 0; n-- {
			out = append(out, md(rnd.Intn(depth+1), vars[rnd.Intn(2)], fmt.Sprint(rnd.Intn(3))))
		}
		return out
	}
	r := &Rule{RuleMetadata: corazarules.RuleMetadata{ParentID_: 7}}
	for i := 0; i < 20000; i++ {
		depth := rnd.Intn(3)
		earlier, collective := gen(depth), gen(depth)
		mr := md(rnd.Intn(depth+1), vars[rnd.Intn(2)], fmt.Sprint(rnd.Intn(3)))
		want := refDouble(earlier, append(append([]types.MatchData{}, collective...), mr))
		got := isMultiphaseDoubleEvaluation(doubleEvalTx(7, earlier), types.PhaseRequestBody, r, &multiphaseMatches{values: collective}, mr)
		if got != want {
			t.Fatalf("earlier=%v collective=%v mr=%v: got %v want %v", earlier, collective, mr, got, want)
		}
	}
}

// countingMD counts ChainLevel calls, the unit of work of the double-evaluation check.
type countingMD struct {
	types.MatchData
	calls *int
}

func (c countingMD) ChainLevel() int {
	*c.calls++
	return c.MatchData.ChainLevel()
}

// Many matched values must not make the checks explode: the work, counted in
// ChainLevel calls, stays linear in the number of values.
func TestDoubleEvaluationManyValues(t *testing.T) {
	const n = 60
	tests := []struct {
		name     string
		rule     corazarules.RuleMetadata
		check    func(*Transaction, types.RulePhase, *Rule, *multiphaseMatches, types.MatchData) bool
		wantSeen bool
		// maxCalls bounds the ChainLevel calls over the 2n checks.
		maxCalls int
	}{
		{"unchained rule", corazarules.RuleMetadata{}, isMultiphaseDoubleEvaluation, false, 2 * n},
		{"chained rule", corazarules.RuleMetadata{ParentID_: 7}, isMultiphaseDoubleEvaluation, true, 20 * n},
		{"chain starter", corazarules.RuleMetadata{ID_: 7}, isMultiphaseMatchedChainValue, true, 20 * n},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			wrap := func(level int, v variables.RuleVariable, val string) types.MatchData {
				return countingMD{md(level, v, val), &calls}
			}
			var earlier, collective []types.MatchData
			for i := 0; i < n; i++ {
				earlier = append(earlier, wrap(0, variables.ArgsGet, fmt.Sprint("q", i)), wrap(1, variables.MatchedVars, fmt.Sprint("q", i)))
				collective = append(collective, wrap(0, variables.ArgsGet, fmt.Sprint("q", i)))
			}
			for i := 0; i < n; i++ {
				collective = append(collective, wrap(0, variables.ArgsPost, fmt.Sprint("b", i)))
			}
			tx := doubleEvalTx(7, earlier)
			// HasChain is read only by isMultiphaseMatchedChainValue.
			r := &Rule{RuleMetadata: tt.rule, HasChain: true}
			matches := &multiphaseMatches{values: collective}
			calls = 0
			for i := 0; i < 2*n; i++ {
				name := fmt.Sprint("q", i)
				if i >= n {
					name = fmt.Sprint("b", i-n)
				}
				got := tt.check(tx, types.PhaseRequestBody, r, matches, wrap(1, variables.MatchedVars, name))
				if want := tt.wantSeen && i < n; got != want {
					t.Fatalf("value %d: got %v want %v", i, got, want)
				}
			}
			if calls > tt.maxCalls {
				t.Errorf("%d ChainLevel calls for %d values, want at most %d", calls, 2*n, tt.maxCalls)
			}
		})
	}
}
