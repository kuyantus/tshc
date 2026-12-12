package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoginOneStopsOnStalledOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsh")
	if err := writeTestExecutable(path, "#!/bin/sh\nwhile :; do printf '%01024d\\n' 0; done\n"); err != nil {
		t.Fatal(err)
	}
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = readEnd.Close() }()
	defer func() { _ = writeEnd.Close() }()
	watchdog := time.AfterFunc(1250*time.Millisecond, func() { _ = readEnd.Close() })
	defer watchdog.Stop()
	r := loginRunner{terminalOutput: writeEnd, timeout: 500 * time.Millisecond}
	start := time.Now()
	err = r.loginOne(t.Context(), &loginJob{tshPath: path})
	elapsed := time.Since(start)
	t.Logf("elapsed=%v, error=%v", elapsed, err)
	if !errors.Is(err, errOutputStalled) || !errors.Is(err, context.DeadlineExceeded) || elapsed > time.Second {
		t.Fatal("blocked output exceeded timeout")
	}
}

func TestLoginJobsStopsOnStalledStatusPipe(t *testing.T) {
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = readEnd.Close(); _ = writeEnd.Close() })
	if err := writeEnd.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := writeEnd.Write(make([]byte, 2<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("fill pipe: %v", err)
	}
	if err := writeEnd.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	watchdog := time.AfterFunc(3*time.Second, func() { _ = readEnd.Close() })
	defer watchdog.Stop()
	calls := 0
	r := loginRunner{statusOutput: writeEnd, timeout: 100 * time.Millisecond, login: func(context.Context, *loginJob) error {
		calls++
		return nil
	}}
	jobs := []loginJob{{name: "first"}, {name: "second", password: []byte("discard")}}
	err = r.loginJobs(t.Context(), jobs, true)
	if !errors.Is(err, errOutputStalled) || calls != 1 || !bytes.Equal(jobs[1].password, make([]byte, 7)) {
		t.Fatalf("after stalled status, got %d calls and error %v", calls, err)
	}
}
