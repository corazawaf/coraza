// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/internal/environment"
	"github.com/corazawaf/coraza/v3/internal/io"
	utils "github.com/corazawaf/coraza/v3/internal/strings"
)

// maxIncludeRecursion is used to avoid DDOS by including files that include
const maxIncludeRecursion = 100

// Parser provides functions to evaluate (compile) SecLang directives
type Parser struct {
	options      *DirectiveOptions
	currentLine  int
	currentFile  string
	currentDir   string
	root         fs.FS
	includeCount int
}

// FromFile imports directives from a file
// It will return error if any directive fails to parse
// or the file does not exist.
// If the path contains a *, it will be expanded to all
// files in the directory matching the pattern.
// A relative pattern with no match in the root is retried next to the
// including file. A pattern that matches nothing only logs a warning.
func (p *Parser) FromFile(profilePath string) error {
	originalDir := p.currentDir

	var files []string
	isGlob := strings.Contains(profilePath, "*")
	if isGlob {
		// A strict fs.FS refuses unclean names and fs.Glob drops that error,
		// so clean the pattern like a named file. The OS root takes it as written.
		pattern := profilePath
		if _, ok := p.root.(io.OSFS); !ok {
			pattern = path.Clean(pattern)
		}
		var err error
		files, err = fs.Glob(p.root, pattern)
		if err != nil {
			return fmt.Errorf("failed to glob: %s", err.Error())
		}

		// Retry a relative pattern next to the including file, like a relative path.
		if len(files) == 0 && p.currentDir != "" && !strings.HasPrefix(profilePath, "/") {
			files, err = fs.Glob(p.root, filepath.ToSlash(filepath.Join(p.currentDir, profilePath)))
			if err != nil {
				return fmt.Errorf("failed to glob: %s", err.Error())
			}
		}

		if len(files) == 0 {
			p.options.WAF.Logger.Warn().Int("line", p.currentLine).Msg("empty glob result")
		}
	} else {
		files = append(files, profilePath)
	}

	for _, profilePath := range files {
		profilePath = strings.TrimSpace(profilePath)
		// Glob results are already resolvable against p.root, in the same frame
		// of reference fs.Glob used to match them, so they must not be
		// re-anchored to currentDir. Doing so pointed the read at a path the
		// glob never matched, and on Windows it also rewrote the forward
		// slashes io/fs mandates into OS separators, which no fs.FS can
		// resolve.
		if !isGlob && !strings.HasPrefix(profilePath, "/") {
			profilePath = p.fsPath(filepath.Join(p.currentDir, profilePath))
		}
		p.currentFile = profilePath
		lastDir := p.currentDir
		p.currentDir = p.fsPath(filepath.Dir(profilePath))
		file, err := fs.ReadFile(p.root, profilePath)
		if err != nil {
			// we don't use defer for this as tinygo does not seem to like it
			p.currentDir = originalDir
			p.currentFile = ""
			return fmt.Errorf("failed to readfile: %s", err.Error())
		}

		err = p.parseString(string(file))
		if err != nil {
			// we don't use defer for this as tinygo does not seem to like it
			p.currentDir = originalDir
			p.currentFile = ""
			return fmt.Errorf("failed to parse string: %s", err.Error())
		}
		// restore the lastDir post processing all includes
		p.currentDir = lastDir
	}
	// we don't use defer for this as tinygo does not seem to like it
	p.currentDir = originalDir
	p.currentFile = ""

	return nil
}

// fsPath returns name in the slash-separated form io/fs requires, so that
// fs.Sub, embed and other fs.FS roots work on Windows too. Names for io.OSFS
// are OS paths and are returned unchanged, as are UNC and device paths, which
// only an OS-backed root can open and whose leading "//" path.Join would drop.
func (p *Parser) fsPath(name string) string {
	if _, ok := p.root.(io.OSFS); ok || len(filepath.VolumeName(name)) > 2 {
		return name
	}
	return filepath.ToSlash(name)
}

// FromString imports directives from a string
// It will return error if any directive fails to parse
// or arguments are invalid
func (p *Parser) FromString(data string) error {
	oldCurrentFile := p.currentFile
	p.currentFile = "_inline_"
	err := p.parseString(data)
	p.currentFile = oldCurrentFile
	return err
}

func (p *Parser) parseString(data string) error {
	scanner := bufio.NewScanner(strings.NewReader(data))
	// The input is in memory: let a line be as long as it, instead of the 64 KiB default.
	scanner.Buffer(nil, len(data)+1)
	var linebuffer strings.Builder
	inBackticks := false
	for scanner.Scan() {
		p.currentLine++
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		if inBackticks && !strings.HasPrefix(line, "`") {
			// Dataset records: only ASCII white space is trimmed.
			line = utils.TrimASCIISpace(raw)
		}
		lineLen := len(line)
		if lineLen == 0 {
			// An empty line ends a pending continuation (it does not end with \).
			if !inBackticks && linebuffer.Len() > 0 {
				if err := p.evaluateLine(strings.TrimSpace(linebuffer.String())); err != nil {
					return err
				}
				linebuffer.Reset()
			}
			continue
		}
		// As a first step, the parser ignores comments (lines starting with "#"), except a line that
		// continues a quoted SecRule operator argument, where "#" is argument text.
		if line[0] == '#' && (inBackticks || !endsInOperatorQuote(linebuffer.String())) {
			continue
		}

		// An indented continued line stays apart from the word before the break:
		// one blank is kept, since list arguments are split on one blank. A pattern
		// in a quoted operator argument is joined as written instead.
		if pending := linebuffer.String(); pending != "" && strings.TrimLeft(raw, " \t") != raw &&
			!strings.ContainsRune(" \t\n", rune(pending[len(pending)-1])) && !endsInOperatorPattern(pending) {
			linebuffer.WriteByte(' ')
		}

		// Looks for a line like "SecDataset test `". The backtick starts an action list.
		// The list will be closed only with a single "`" line.
		if !inBackticks && line[lineLen-1] == '`' {
			inBackticks = true
		} else if inBackticks && line[0] == '`' {
			inBackticks = false
		}

		if inBackticks {
			linebuffer.WriteString(line)
			linebuffer.WriteString("\n")
			continue
		}

		// Check if line ends with \
		if line[lineLen-1] == '\\' {
			linebuffer.WriteString(strings.TrimSuffix(line, "\\"))
		} else {
			linebuffer.WriteString(line)
			err := p.evaluateLine(linebuffer.String())
			if err != nil {
				return err
			}
			linebuffer.Reset()
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if inBackticks {
		return errors.New("backticks left open")
	}
	// A continuation still open at the end of the input is evaluated, not dropped.
	if linebuffer.Len() > 0 {
		return p.evaluateLine(strings.TrimSpace(linebuffer.String()))
	}
	return nil
}

// endsInOperatorQuote reports whether s, a pending continued directive, is a SecRule
// whose quoted operator argument is still open.
func endsInOperatorQuote(s string) bool {
	dir, rest, _ := strings.Cut(strings.TrimLeft(s, " \t"), " ")
	if !strings.EqualFold(dir, "SecRule") {
		return false
	}
	_, rest, _ = strings.Cut(strings.TrimLeft(rest, " \t"), " ")
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" || rest[0] != '"' {
		return false
	}
	_, _, err := cutQuotedString(rest)
	return err != nil
}

// endsInOperatorPattern reports whether s ends inside the quoted operator argument
// of a SecRule whose operator does not take a list of words split on blanks.
func endsInOperatorPattern(s string) bool {
	if !endsInOperatorQuote(s) {
		return false
	}
	_, rest, _ := strings.Cut(strings.TrimLeft(s, " \t"), " ")
	_, rest, _ = strings.Cut(strings.TrimLeft(rest, " \t"), " ")
	op, _, _ := strings.Cut(strings.TrimLeft(rest, " \t")[1:], " ")
	return !strings.EqualFold(strings.TrimPrefix(op, "!"), "@pm")
}

func (p *Parser) evaluateLine(l string) error {
	if l == "" || l[0] == '#' {
		return errors.New("invalid line")
	}
	// first we get the directive
	dir, opts, _ := strings.Cut(l, " ")

	p.options.WAF.Logger.Debug().Str("line", l).Msg("Parsing directive")
	directive := strings.ToLower(dir)

	// Blanks before the argument are not part of it; an argument may be
	// enclosed in double or single quotes (only the enclosing pair is removed).
	opts = strings.TrimSpace(opts)
	if len(opts) >= 3 {
		opts = utils.MaybeRemoveQuotes(opts)
	}

	if directive == "include" {
		// this is a special hardcoded case
		// we cannot add it as a directive type because there are recursion issues
		// note a user might still include another file that includes the original file
		// generating a DDOS attack
		if p.includeCount >= maxIncludeRecursion {
			return p.logAndReturnErr(fmt.Sprintf("cannot include more than %d files", maxIncludeRecursion))
		}
		p.includeCount++
		return p.FromFile(opts)
	}

	d, ok := directivesMap[directive]
	var customHandler plugintypes.Directive
	if !ok || d == nil {
		customHandler, ok = lookupCustomDirective(directive)
		if !ok {
			return p.logAndReturnErr(fmt.Sprintf("unknown directive %q", directive))
		}
	}

	p.options.Raw = l
	p.options.Opts = opts
	p.options.Parser.LastLine = p.currentLine
	p.options.Parser.ConfigFile = p.currentFile
	p.options.Parser.ConfigDir = p.currentDir
	p.options.Parser.Root = p.root
	if environment.HasAccessToFS {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		p.options.Parser.WorkingDir = wd
	}

	if customHandler != nil {
		if err := customHandler(plugintypes.DirectiveOptions{Name: directive, Arguments: opts}); err != nil {
			return fmt.Errorf("failed to compile the directive %q: %w", directive, err)
		}

		return nil
	}

	if err := d(p.options); err != nil {
		return fmt.Errorf("failed to compile the directive %q: %w", directive, err)
	}

	return nil
}

func (p *Parser) logAndReturnErr(msg string) error {
	p.options.WAF.Logger.Error().Int("line", p.currentLine).Msg(msg)
	return errors.New(msg)
}

// SetRoot sets the root of the filesystem for resolving paths. If not set, the OS's
// filesystem is used. Some use cases for setting a root are
//
// - os.DirFS to set a path to resolve relative paths from.
// - embed.FS to read rules from an embedded filesystem.
// - zip.Reader to read rules from a zip file.
func (p *Parser) SetRoot(root fs.FS) {
	p.root = root
}

// NewParser creates a new parser from a WAF instance
// Rules and settings will be inserted into the WAF
// rule container (RuleGroup).
func NewParser(waf *corazawaf.WAF) *Parser {
	p := &Parser{
		options: &DirectiveOptions{
			WAF:      waf,
			Datasets: make(map[string][]string),
		},
		root: io.OSFS{},
	}
	return p
}

type ParserConfig struct {
	DisabledRuleActions         []string
	DisabledRuleOperators       []string
	RuleDefaultActions          []string
	HasRuleDefaultActions       bool
	IgnoreRuleCompilationErrors bool
	LastLine                    int
	ConfigFile                  string
	ConfigDir                   string
	Root                        fs.FS
	WorkingDir                  string
	// skipChainLinks is set while the links of a chain dropped for an ignored
	// compilation error are being read, see skipBrokenChainLink.
	skipChainLinks bool
}
