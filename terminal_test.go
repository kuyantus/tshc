//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/creack/pty"
)

func TestTerminalSecretInputReadsLine(t *testing.T) {
	t.Parallel()

	master, terminal, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = master.Close()
		_ = terminal.Close()
	})

	restore, err := disableTerminalEcho(int(terminal.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restore() })

	writeErr := make(chan error, 1)
	go func() {
		_, err := master.Write([]byte("terminal-secret\n"))
		writeErr <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	secret, err := (terminalSecretInput{file: terminal}).ReadSecret(ctx)
	if err != nil {
		t.Fatalf("ReadSecret() error = %v", err)
	}
	defer clear(secret)
	if err := <-writeErr; err != nil {
		t.Fatalf("write PTY input: %v", err)
	}
	if got := string(secret); got != "terminal-secret" {
		t.Errorf("ReadSecret() = %q, want terminal-secret", got)
	}
}

func TestTerminalSecretInputHonorsCancellation(t *testing.T) {
	t.Parallel()

	master, terminal, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = master.Close()
		_ = terminal.Close()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = (terminalSecretInput{file: terminal}).ReadSecret(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ReadSecret() error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("ReadSecret() returned after %v", elapsed)
	}
}

func TestTerminalSecretInputDiscardsInterruptedLine(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(slave.Close(), master.Close()); err != nil {
			t.Error(err)
		}
	})
	in := terminalSecretInput{file: slave}
	if _, err = master.Write([]byte("123456")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err = in.ReadSecret(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first read: %v", err)
	}
	if _, err = master.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(t.Context(), time.Second)
	defer cancel2()
	got, err := in.ReadSecret(ctx2)
	defer clear(got)
	if err != nil || len(got) != 0 {
		t.Fatalf("next prompt received %d bytes from previous prompt, err=%v", len(got), err)
	}
}
