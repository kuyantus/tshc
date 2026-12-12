package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

var errExitedDuringInput = errors.New("tsh exited while waiting for input")

func (r loginRunner) loginOne(ctx context.Context, job *loginJob) error {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	args := []string{"login", "--proxy=" + job.proxy, "--user=" + job.username}
	args = append(args, job.tshArgs...)
	command := exec.CommandContext(ctx, job.tshPath, args...) // #nosec G204 -- tshPath is resolved and validated; arguments are passed without a shell.
	command.Cancel = func() error {
		if command.Process == nil {
			return nil
		}
		// pty.Start makes tsh the session leader; kill the group to include its children.
		err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	command.WaitDelay = time.Second
	master, err := pty.Start(command)
	if err != nil {
		return fmt.Errorf("start tsh: %w", err)
	}
	terminal, err := loginTerminal(master)
	if err != nil {
		cancel()
		_ = command.Wait()
		return fmt.Errorf("configure tsh terminal: %w", err)
	}
	// Wait has one owner. Child exit stops manual input, but the PTY reader
	// must still drain any final status lines before closing the terminal.
	inputCtx, stopInput := context.WithCancelCause(ctx)
	waited := make(chan error, 1)
	go func() {
		err := command.Wait()
		stopInput(errExitedDuringInput)
		waited <- err
	}()
	closedOnCancel := make(chan struct{})
	closeOnCancel := context.AfterFunc(ctx, func() {
		_ = terminal.Close()
		close(closedOnCancel)
	})

	r.terminalOutput = loginOutput(ctx, r.terminalOutput)
	terminalOutput := r.terminalOutput
	var statusFilter *teleportStatusFilter
	if r.compactStatus {
		statusFilter = &teleportStatusFilter{output: terminalOutput}
		terminalOutput = statusFilter
	}
	exchangeErr := exchangePrompts(ctx, terminal, terminalOutput, func(kind promptKind) ([]byte, error) {
		switch kind {
		case promptPassword:
			// exchangePrompts owns and clears the buffer after the first answer.
			password := job.password
			job.password = nil
			return password, nil
		case promptTOTP:
			if err := inputCtx.Err(); err != nil {
				return nil, err
			}
			return job.readTOTP(inputCtx, r.input, r.terminalOutput)
		default:
			return nil, fmt.Errorf("unsupported prompt kind %d", kind)
		}
	})
	if statusFilter != nil {
		exchangeErr = errors.Join(exchangeErr, statusFilter.flush())
	}
	if exchangeErr != nil {
		cancel()
	}
	if !closeOnCancel() {
		<-closedOnCancel
	}
	closeErr := terminal.Close()
	waitErr := <-waited
	if errors.Is(exchangeErr, context.Canceled) && errors.Is(context.Cause(inputCtx), errExitedDuringInput) {
		return errors.Join(errExitedDuringInput, waitErr, exchangeErr)
	}

	if exchangeErr != nil {
		return exchangeErr
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if closeErr != nil && !errors.Is(closeErr, io.EOF) && !errors.Is(closeErr, os.ErrClosed) {
		return fmt.Errorf("close tsh terminal: %w", closeErr)
	}
	if waitErr != nil {
		return fmt.Errorf("tsh exited unsuccessfully: %w", waitErr)
	}
	return nil
}

// loginTerminal takes ownership of master. A blocking read can outlive
// Close when a descendant keeps the slave open outside the process group.
// Register an already nonblocking descriptor with the Go poller.
func loginTerminal(master *os.File) (*os.File, error) {
	name := master.Name()
	fd, dupErr := unix.FcntlInt(master.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	closeErr := master.Close()
	if dupErr != nil {
		return nil, errors.Join(fmt.Errorf("duplicate PTY: %w", dupErr), closeErr)
	}
	if closeErr != nil {
		return nil, errors.Join(fmt.Errorf("close original PTY: %w", closeErr), unix.Close(fd))
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, errors.Join(fmt.Errorf("set nonblocking PTY: %w", err), unix.Close(fd))
	}
	terminal := os.NewFile(uintptr(fd), name)
	if err := terminal.SetDeadline(time.Time{}); err != nil {
		return nil, errors.Join(fmt.Errorf("register PTY with poller: %w", err), terminal.Close())
	}
	if err := disablePTYEcho(terminal); err != nil {
		return nil, errors.Join(fmt.Errorf("disable tsh terminal echo: %w", err), terminal.Close())
	}
	return terminal, nil
}

// This PTY belongs to the child. Closing it ends its lifetime, so its echo
// settings need no restoration. Control keeps the descriptor valid if the
// cancellation callback closes the file while a prompt is being handled.
func disablePTYEcho(file *os.File) error {
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var echoErr error
	if err := conn.Control(func(fd uintptr) {
		_, echoErr = disableTerminalEcho(int(fd))
	}); err != nil {
		return err
	}
	return echoErr
}
