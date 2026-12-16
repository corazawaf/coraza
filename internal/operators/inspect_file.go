// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.inspectFile

package operators

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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
// true if the external program indicates a match (non-'1' output), false on timeout, start failure or '1' output.
// The exit status is ignored.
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
	return &inspectFile{path: p, timeout: 10 * time.Second}, nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func (o *inspectFile) Evaluate(tx plugintypes.TransactionState, value string) bool {
	// TODO add relative path capabilities
	// TODO add lua special support
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	// Add /bin/bash to context?
	cmd := exec.CommandContext(ctx, o.path, value)
	cmd.Env = withTransactionEnv(os.Environ(), tx)
	killProcessGroupOnCancel(cmd)
	cmd.WaitDelay = pipeWaitDelay
	// Only stdout is the answer; what the program writes to stderr must not change it.
	output, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return false
	}
	// The verdict is the output; a non-zero exit status, or a process left behind holding
	// the output pipe, does not discard it.
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) && !errors.Is(err, exec.ErrWaitDelay) {
		return false
	}
	return len(output) > 0 && output[0] != '1'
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
