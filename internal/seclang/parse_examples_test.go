package seclang

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/environment"
)

// Every ```seclang example in directives.go must actually parse.
func TestDocExamplesParse(t *testing.T) {
	src, err := os.ReadFile("directives.go")
	if err != nil {
		t.Fatal(err)
	}
	fence := regexp.MustCompile(`^\s*// ` + "```" + `([a-z]*)\s*$`)
	var blocks []string
	var cur []string
	in := false
	for l := range strings.SplitSeq(string(src), "\n") {
		if m := fence.FindStringSubmatch(l); m != nil {
			if !in {
				in = true
				cur = nil
			} else {
				in = false
				blocks = append(blocks, strings.Join(cur, "\n"))
			}
			continue
		}
		if in {
			cur = append(cur, strings.TrimPrefix(strings.TrimPrefix(l, "//"), " "))
		}
	}
	if len(blocks) == 0 {
		t.Fatal("no example blocks found")
	}
	t.Logf("checking %d example blocks", len(blocks))
	for _, b := range blocks {
		if strings.TrimSpace(b) == "" {
			continue
		}
		// These parse correctly but their handlers validate against something
		// a one-line example cannot supply: a path that exists on the machine
		// running the tests, or a rule the example has not declared.
		if strings.HasPrefix(b, "SecUploadDir") || strings.HasPrefix(b, "SecDebugLog ") ||
			strings.HasPrefix(b, "SecRuleUpdateTargetById") || strings.HasPrefix(b, "SecRuleUpdateActionById") ||
			strings.HasPrefix(b, "SecDataDir") ||
			strings.HasPrefix(b, "SecRemoteRules ") {
			continue
		}
		t.Run(strings.SplitN(strings.TrimSpace(b), "\n", 2)[0], func(t *testing.T) {
			p := NewParser(corazawaf.NewWAF())
			err := p.FromString(b)

			// SecUploadKeepFiles and SecTmpSaveUploadedFiles are syntactically fine either way,
			// but their handlers refuse to enable writing/keeping files when the build has no
			// filesystem access. Assert whichever outcome this build owes us,
			// rather than skipping the example in both.
			if (strings.HasPrefix(b, "SecUploadKeepFiles") || strings.HasPrefix(b, "SecTmpSaveUploadedFiles")) && !environment.HasAccessToFS {
				if err == nil {
					t.Errorf("expected %q to be refused without filesystem access", strings.TrimSpace(b))
				}
				return
			}
			if err != nil {
				t.Errorf("example does not parse: %v\n%s", err, b)
			}
		})
	}
}
