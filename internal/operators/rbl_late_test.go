// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package operators

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/foxcpp/go-mockdns"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// slowTXTConn delays the answer to a TXT question.
type slowTXTConn struct {
	*net.UDPConn
	slow bool
}

func (c *slowTXTConn) Write(p []byte) (int, error) {
	i := 12
	for i < len(p) && p[i] != 0 {
		i += int(p[i]) + 1
	}
	if i+2 < len(p) && p[i+1] == 0 && p[i+2] == 16 {
		c.slow = true
	}
	return c.UDPConn.Write(p)
}

func (c *slowTXTConn) Read(p []byte) (int, error) {
	if c.slow {
		time.Sleep(timeout + 400*time.Millisecond)
	}
	return c.UDPConn.Read(p)
}

// A TXT answer that arrives after the timeout must not be written to the transaction.
func TestRblLateAnswerIsDropped(t *testing.T) {
	op, err := newRBL(plugintypes.OperatorOptions{Arguments: "xbl.spamhaus.org"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mockdns.NewServerWithLogger(map[string]mockdns.Zone{
		"blocked.xbl.spamhaus.org.": {A: []string{"1.2.3.6"}, TXT: []string{"blocked"}},
	}, &testLogger{t}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	r := op.(*rbl).resolver
	srv.PatchNet(r)
	defer mockdns.UnpatchNet(r)
	dial := r.Dial
	r.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if u, ok := c.(*net.UDPConn); ok && err == nil {
			return &slowTXTConn{UDPConn: u}, nil
		}
		return c, err
	}

	tx := corazawaf.NewWAF().NewTransaction()
	if op.Evaluate(tx, "blocked") {
		t.Fatal("expected the lookup to time out")
	}
	time.Sleep(time.Second)
	if got := tx.Variables().TX().Get("httpbl_msg"); len(got) != 0 {
		t.Errorf("late answer was written to the transaction: %q", got)
	}
}
