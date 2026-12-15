// Copyright (C) 2026 Threat Tape LLC
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/threattape/nitewatch/agent/internal/api"
)

// Issue #37: when the dashboard port is already held, the agent used to log
// "server stopped: ... address already in use", keep running, and announce a
// dashboard link that points at whatever else owns the port. These tests drive
// the real binary, because the bug lives in how main sequences bind and
// announce, not in any one function.
//
// The port is fixed (api.DefaultAddr) and there is deliberately no flag for it,
// so a test cannot choose its own. If something else already holds it, such as
// a real running agent, the test skips rather than interfere with it.

func TestPortAlreadyHeldIsFatalAndNotAnnounced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("drives the Linux build of the binary")
	}
	blocker, err := net.Listen("tcp", api.DefaultAddr)
	if err != nil {
		t.Skipf("%s is held by something else (a real agent?); not interfering: %v", api.DefaultAddr, err)
	}
	defer blocker.Close()

	// Built into a temp dir because the agent keeps its log, token and ledger
	// next to its own executable. Nothing touches the developer's real install.
	dir := t.TempDir()
	bin := filepath.Join(dir, "nitewatch")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin,
		"-replay", filepath.Join("..", "..", "testdata", "traces", "direction.jsonl"),
		"-serve", "-open=false",
		"-db", filepath.Join(dir, "nitewatch.db"),
		"-no-feeds", "-no-recon", "-no-resolve")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()
	output := out.String()

	if ctx.Err() != nil {
		t.Fatalf("agent kept running with its dashboard port already taken; it must exit. output:\n%s", output)
	}
	var ee *exec.ExitError
	if !errors.As(runErr, &ee) || ee.ExitCode() == 0 {
		t.Fatalf("want a non-zero exit when the port is taken, got %v. output:\n%s", runErr, output)
	}
	for _, banned := range []string{"running; dashboard at", "Open the dashboard:"} {
		if strings.Contains(output, banned) {
			t.Errorf("must not announce the dashboard when the bind failed; found %q in:\n%s", banned, output)
		}
	}
	if !strings.Contains(output, api.DefaultAddr) || !strings.Contains(strings.ToLower(output), "already") {
		t.Errorf("message should say something already holds %s; got:\n%s", api.DefaultAddr, output)
	}
}
