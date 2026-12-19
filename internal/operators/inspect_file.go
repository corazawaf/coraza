// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.inspectFile

package operators

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Executes an external program for every variable in the target list. Useful for integrating
// external validation tools (virus scanners, content analyzers, etc.). The program receives
// the variable value as a command-line argument and has a 10-second timeout,
// which also ends the processes the program started (where the system supports it).
//
// Arguments:
// Path to the external program/script to execute. The program should return '1' in the first
// byte of output to indicate a match, any other output indicates no match.
// Only standard output counts; what the program writes to standard error is ignored.
//
// Returns:
// A load error if the program does not exist, is a directory or is not executable.
// Otherwise true if the external program indicates a match (non-'1' output), false on timeout, start
// failure or '1' output. A timeout and a start failure are written to the debug log. The exit status
// is ignored. A value the program cannot be started with (a NUL byte, or longer than the system allows
// for one argument) also returns true, since it was not inspected.
//
// Example:
// ```seclang
// # Scan uploaded files with external antivirus
// SecRule FILES_TMPNAMES "@inspectFile /usr/local/bin/av-scan.sh" "id:203,deny,log,msg:'Virus detected'"
//
// # Custom content validation script
// SecRule REQUEST_BODY "@inspectFile /opt/waf/scripts/validate-content.py" "id:204,deny"
// ```
type inspectFile struct {
	path    string
	timeout time.Duration
}

// pipeWaitDelay bounds the wait for the output pipe after the program ended or was killed.
const pipeWaitDelay = time.Second

var _ plugintypes.Operator = (*inspectFile)(nil)

func newInspectFile(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	p := options.Arguments
	if p == "" {
		return nil, errors.New("@inspectFile requires the path of a program")
	}
	if strings.EqualFold(filepath.Ext(p), ".lua") {
		return nil, errors.New("@inspectFile does not support Lua scripts, use an executable program")
	}
	if !filepath.IsAbs(p) {
		// A relative program is looked up in the config directory first, as the file operators do.
		for _, dir := range options.Path {
			if cand := filepath.Join(dir, p); fileExists(cand) {
				p = cand
				break
			}
		}
	}
	// Fail at load time, as @pmFromFile does for a missing data file, instead of never matching.
	if _, err := exec.LookPath(p); err != nil {
		return nil, fmt.Errorf("@inspectFile cannot run program %q: %w", p, err)
	}
	return &inspectFile{path: p, timeout: 10 * time.Second}, nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func (o *inspectFile) Evaluate(tx plugintypes.TransactionState, value string) bool {
	// A NUL byte cannot be part of an argument, so the program would not start. The value comes
	// from the client; it must not pass as accepted.
	if strings.IndexByte(value, 0) != -1 {
		return true
	}
	// TODO add relative path capabilities
	// TODO add lua special support
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	// Add /bin/bash to context?
	cmd := exec.CommandContext(ctx, o.path, value)
	cmd.Env = withTransactionEnv(os.Environ(), tx)
	killProcessGroupOnCancel(cmd)
	cmd.WaitDelay = pipeWaitDelay
	// Only the first stdout byte is used; the rest is drained, not buffered. What the
	// program writes to stderr must not change the verdict.
	var output firstByte
	cmd.Stdout = &output
	err := cmd.Run()
	if isArgumentTooLong(err) {
		// Same as above: the value itself kept the program from starting.
		return true
	}
	if ctx.Err() == context.DeadlineExceeded {
		if tx != nil {
			o.debugEvent(tx).Str("timeout", o.timeout.String()).Msg("@inspectFile program timed out")
		}
		return false
	}
	// The verdict is the output; a non-zero exit status, or a process left behind holding
	// the output pipe, does not discard it.
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) && !errors.Is(err, exec.ErrWaitDelay) {
		if tx != nil {
			o.debugEvent(tx).Err(err).Msg("@inspectFile program could not be started")
		}
		return false
	}
	return output.seen && output.b != '1'
}

// debugEvent starts a debug log entry with the program path and, when the rule has one, its id.
func (o *inspectFile) debugEvent(tx plugintypes.TransactionState) debuglog.Event {
	ev := tx.DebugLogger().Debug().Str("program", o.path)
	if v := tx.Variables(); v != nil && v.Rule() != nil {
		if ids := v.Rule().Get("id"); len(ids) > 0 {
			ev = ev.Str("rule_id", ids[0])
		}
	}
	return ev
}

// firstByte keeps the first byte written to it and discards the rest.
type firstByte struct {
	b    byte
	seen bool
}

func (w *firstByte) Write(p []byte) (int, error) {
	if !w.seen && len(p) > 0 {
		w.b, w.seen = p[0], true
	}
	return len(p), nil
}

// withTransactionEnv adds the transaction's ENV entries (set by setenv) to env.
func withTransactionEnv(env []string, tx plugintypes.TransactionState) []string {
	if tx == nil || tx.Variables() == nil || tx.Variables().Env() == nil {
		return env
	}
	for _, m := range tx.Variables().Env().FindAll() {
		// A process environment entry cannot hold a NUL byte: export it as the
		// text \x00 so the rest of the value stays visible to the subprocess.
		v := strings.ReplaceAll(m.Value(), "\x00", `\x00`)
		env = append(env, m.Key()+"="+v)
	}
	return env
}

func init() {
	Register("inspectFile", newInspectFile)
}
