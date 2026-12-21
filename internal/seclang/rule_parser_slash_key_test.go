// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.multiphase_evaluation

package seclang

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// The load warnings for a plain key with a slash at one end only, and for a regex key that reads like several
// targets, up to the key's value.
const (
	noClosingSlash = `has no closing slash, so it is read as a literal name; a regex key needs a closing slash too collection="ARGS" key=`
	noOpeningSlash = `does not start with one, so it is read as a literal name; a regex key needs an opening slash too collection="ARGS" key=`
	severalTargets = `regex key looks like several targets; quote it if the '|' or ',' belongs to the regex, or close or remove the slash if you meant separate targets collection="ARGS" key=`
)

func TestVariableKeyWithSlashKeepsTargets(t *testing.T) {
	tests := []struct {
		vars string
		want int
		// keys is the targets as slashKeyTargets renders them, with keys in the case the default build stores them,
		// or a part of the error when want is 0 (the list does not load)
		keys string
		// warns are parts of the load warnings, one per warning, in order
		warns []string
	}{
		{"ARGS:redirect/url", 1, `ARGS:"redirect/url"`, nil},
		{"REQUEST_COOKIES:a/b|ARGS:x", 2, `REQUEST_COOKIES:"a/b", ARGS:"x"`, nil},
		{"ARGS_NAMES|ARGS:a/b|REQUEST_COOKIES", 3, `ARGS_NAMES, ARGS:"a/b", REQUEST_COOKIES`, nil},
		{"ARGS|!ARGS:foo/bar|REQUEST_HEADERS:User-Agent", 2, `ARGS !"foo/bar", REQUEST_HEADERS:"user-agent"`, nil},
		{"ARGS:'a/b'", 1, `ARGS:"a/b"`, nil},
		{`ARGS:/^a\/b$/|ARGS:x`, 2, `ARGS:/^a\/b$/, ARGS:"x"`, nil},
		// a key that starts with a slash and has no unescaped slash after it is a literal name, with a warning (#1880)
		{"ARGS:/token", 1, `ARGS:"/token"`, []string{noClosingSlash + `"/token"`}},
		{"ARGS:/token|REQUEST_HEADERS", 2, `ARGS:"/token", REQUEST_HEADERS`, []string{noClosingSlash + `"/token"`}},
		{"ARGS:/abc|ARGS:zzz", 2, `ARGS:"/abc", ARGS:"zzz"`, []string{noClosingSlash + `"/abc"`}},
		{"TX:/^a/|ARGS:/abc|ARGS:x", 3, `TX:/^a/, ARGS:"/abc", ARGS:"x"`, []string{noClosingSlash + `"/abc"`}},
		{"&ARGS:/token", 1, `&ARGS:"/token"`, []string{noClosingSlash + `"/token"`}},
		{"ARGS|!ARGS:/token", 1, `ARGS !"/token"`, []string{noClosingSlash + `"/token"`}},
		{"ARGS:/", 1, `ARGS:"/"`, []string{noClosingSlash + `"/"`}},
		{`ARGS:/a\/`, 1, `ARGS:"/a\/"`, []string{noClosingSlash + `"/a\\/"`}},
		{`ARGS:/a\/|ARGS:x`, 2, `ARGS:"/a\/", ARGS:"x"`, []string{noClosingSlash + `"/a\\/"`}},
		{`ARGS:/a|ARGS:b\/`, 2, `ARGS:"/a", ARGS:"b\/"`, []string{noClosingSlash + `"/a"`, noOpeningSlash + `"b\\/"`}},
		{`ARGS:/a|ARGS:'b\/'`, 2, `ARGS:"/a", ARGS:"b\/"`, []string{noClosingSlash + `"/a"`}},
		{"ARGS:/g:''", 1, `ARGS:"/g:"`, []string{noClosingSlash + `"/g:"`}},
		{"ARGS:/a|b", 0, "unknown variable", []string{noClosingSlash + `"/a"`}},
		{"REQUEST_URI:/abc", 0, "non-selectable collection", nil},
		{"ARGS:/a|ARGS:'b", 0, "unclosed quote", []string{noClosingSlash + `"/a"`}},
		// a key that ends with a slash and does not start with one keeps it, with a warning
		{"ARGS:token/", 1, `ARGS:"token/"`, []string{noOpeningSlash + `"token/"`}},
		{"ARGS:token/|ARGS:x", 2, `ARGS:"token/", ARGS:"x"`, []string{noOpeningSlash + `"token/"`}},
		// a closing slash keeps the regex; an unquoted regex that reads like several targets ('|' or ',', then an
		// optional '!' or '&', a variable name and ':') loads as before, with a warning
		{"ARGS:/abc/", 1, `ARGS:/abc/`, nil},
		{"ARGS:/^id_/", 1, `ARGS:/^id_/`, nil},
		{"ARGS:/ab/x", 1, `ARGS:/ab/`, nil},
		{"ARGS:/a|b/", 1, `ARGS:/a|b/`, nil},
		{`ARGS:/\d|b\\/`, 1, `ARGS:/\d|b\\/`, nil},
		{"ARGS:/^(a|b)$/", 1, `ARGS:/^(a|b)$/`, nil},
		{"ARGS:/a,b/", 1, `ARGS:/a,b/`, nil},
		{"ARGS:/(x|args)$/", 1, `ARGS:/(x|args)$/`, nil},
		{"ARGS:/x|args)$/", 0, "error parsing regexp", nil},
		{"ARGS:/date|time/", 1, `ARGS:/date|time/`, nil},
		{"REQUEST_COOKIES:/token|sessionid/", 1, `REQUEST_COOKIES:/token|sessionid/`, nil},
		{"ARGS:/a|ARGS|b/", 1, `ARGS:/a|args|b/`, nil},
		{"ARGS:/a,TX/", 1, `ARGS:/a,tx/`, nil},
		// a word before ':' that is not a variable name does not warn
		{"ARGS:/a|foo:b/", 1, `ARGS:/a|foo:b/`, nil},
		{"ARGS:/^(?:https?|ftp):/", 1, `ARGS:/^(?:https?|ftp):/`, nil},
		{`ARGS:/a\|ARGS:b/`, 1, `ARGS:/a\|args:b/`, nil},
		{"ARGS:'/bar|ARGS:foo/'", 1, `ARGS:/bar|args:foo/`, nil},
		{"ARGS:/bar|ARGS:foo/", 1, `ARGS:/bar|args:foo/`, []string{severalTargets + `"/bar|ARGS:foo/"`}},
		{"ARGS:/a|TX:b/", 1, `ARGS:/a|tx:b/`, []string{severalTargets + `"/a|TX:b/"`}},
		{"ARGS:/|ARGS:x/", 1, `ARGS:/|args:x/`, []string{severalTargets + `"/|ARGS:x/"`}},
		{"ARGS:/a|&ARGS:b/", 1, `ARGS:/a|&args:b/`, []string{severalTargets + `"/a|&ARGS:b/"`}},
		{"ARGS:/a,!args:b/", 1, `ARGS:/a,!args:b/`, []string{severalTargets + `"/a,!args:b/"`}},
		{"ARGS:/a|!ARGS:b/", 1, `ARGS:/a|!args:b/`, []string{severalTargets + `"/a|!ARGS:b/"`}},
		{"ARGS:/a,ARGS:b/", 1, `ARGS:/a,args:b/`, []string{severalTargets + `"/a,ARGS:b/"`}},
		{"ARGS:/a|args:b/", 1, `ARGS:/a|args:b/`, []string{severalTargets + `"/a|args:b/"`}},
		{`ARGS:/a\\|ARGS:b/`, 1, `ARGS:/a\\|args:b/`, []string{severalTargets + `"/a\\\\|ARGS:b/"`}},
		{"ARGS:/^(?:a|tx:b)$/", 1, `ARGS:/^(?:a|tx:b)$/`, []string{severalTargets + `"/^(?:a|tx:b)$/"`}},
		{"ARGS|!ARGS:/a|TX:b/", 1, `ARGS !/a|TX:b/`, []string{severalTargets + `"/a|TX:b/"`}},
		{"ARGS:/token|ARGS:redirect/url", 0, "unknown variable", []string{severalTargets + `"/token|ARGS:redirect/"`}},
		// quoted keys and XPath keys read as before, without a warning
		{"ARGS:'/abc'", 1, `ARGS:/abc/`, nil},
		{"ARGS:'token/'", 1, `ARGS:"token/"`, nil},
		{"XML:/*", 1, `XML:"/*"`, nil},
		{"XML:/", 1, `XML`, nil},
		{"JSON:/a/", 1, `JSON:"/a"`, nil},
	}
	// The coraza.rule.case_sensitive_args_keys build stores ARGS keys as written; it changes these rows' targets.
	// Exception keys are stored as written in both builds.
	caseSensitiveKeys := map[string]string{
		"ARGS:/a|ARGS|b/":       `ARGS:/a|ARGS|b/`,
		"ARGS:/a,TX/":           `ARGS:/a,TX/`,
		`ARGS:/a\|ARGS:b/`:      `ARGS:/a\|ARGS:b/`,
		"ARGS:'/bar|ARGS:foo/'": `ARGS:/bar|ARGS:foo/`,
		"ARGS:/bar|ARGS:foo/":   `ARGS:/bar|ARGS:foo/`,
		"ARGS:/a|TX:b/":         `ARGS:/a|TX:b/`,
		"ARGS:/|ARGS:x/":        `ARGS:/|ARGS:x/`,
		"ARGS:/a|&ARGS:b/":      `ARGS:/a|&ARGS:b/`,
		"ARGS:/a|!ARGS:b/":      `ARGS:/a|!ARGS:b/`,
		"ARGS:/a,ARGS:b/":       `ARGS:/a,ARGS:b/`,
		`ARGS:/a\\|ARGS:b/`:     `ARGS:/a\\|ARGS:b/`,
	}
	// FoldKeyRegex leaves a key regex as written only when the collection's keys keep case.
	argsKeepCase := corazawaf.FoldKeyRegex(variables.Args, "A") == "A"
	for _, tt := range tests {
		t.Run(tt.vars, func(t *testing.T) {
			logs := &bytes.Buffer{}
			waf := corazawaf.NewWAF()
			waf.Logger = debuglog.Default().WithLevel(debuglog.LevelWarn).WithOutput(logs)
			rp := RuleParser{rule: corazawaf.NewRule(), options: RuleOptions{WAF: waf}}
			err := rp.ParseVariables(tt.vars)
			switch {
			case tt.want == 0:
				if err == nil || !strings.Contains(err.Error(), tt.keys) {
					t.Fatalf("got error %v, want one containing %q", err, tt.keys)
				}
			case err != nil:
				t.Fatal(err)
			default:
				got := reflect.ValueOf(rp.rule).Elem().FieldByName("variables").Len()
				if got != tt.want {
					t.Errorf("got %d targets, want %d", got, tt.want)
				}
				want := tt.keys
				if k, ok := caseSensitiveKeys[tt.vars]; ok && argsKeepCase {
					want = k
				}
				if keys := slashKeyTargets(rp.rule); keys != want {
					t.Errorf("got targets %s, want %s", keys, want)
				}
			}
			var warns []string
			for _, l := range strings.Split(logs.String(), "\n") {
				if strings.Contains(l, "[WARN]") {
					warns = append(warns, l)
				}
			}
			if len(warns) != len(tt.warns) {
				t.Fatalf("got warnings %q, want %d", warns, len(tt.warns))
			}
			for i, w := range tt.warns {
				if !strings.Contains(warns[i], w) {
					t.Errorf("got warning %q, want one containing %q", warns[i], w)
				}
			}
		})
	}
}

// slashKeyTargets renders the parsed targets as NAME, NAME:"literal key" or NAME:/regex key/,
// with & for a count and !"key" or !/regex/ for each exception, separated by ", ".
func slashKeyTargets(r *corazawaf.Rule) string {
	key := func(v reflect.Value) string {
		k := v.FieldByName("KeyStr").String()
		if v.FieldByName("KeyRx").IsNil() {
			k = `"` + k + `"`
		}
		return k
	}
	vs := reflect.ValueOf(r).Elem().FieldByName("variables")
	out := make([]string, 0, vs.Len())
	for i := 0; i < vs.Len(); i++ {
		v := vs.Index(i)
		s := variables.RuleVariable(v.FieldByName("Variable").Uint()).Name()
		if v.FieldByName("Count").Bool() {
			s = "&" + s
		}
		if v.FieldByName("KeyStr").String() != "" {
			s += ":" + key(v)
		}
		ex := v.FieldByName("Exceptions")
		for j := 0; j < ex.Len(); j++ {
			s += " !" + key(ex.Index(j))
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}
