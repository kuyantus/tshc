package main

import (
	"bytes"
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

const promptBufferLimit = 16 * 1024

var (
	errExitedDuringInput = errors.New("tsh exited while waiting for input")
	passwordPrompts      = [][]byte{
		[]byte("enter password"),
	}
	codePrompts = [][]byte{
		[]byte("enter your otp"),
		[]byte("enter an otp code"),
		[]byte("enter a code from a otp device"),
		[]byte("enter a code from an otp device"),
	}
)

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

func (j *loginJob) readTOTP(ctx context.Context, input secretInput, output io.Writer) ([]byte, error) {
	if j.totpSource == totpSourceKeePass {
		if j.totp == nil {
			return nil, errors.New("KeePass TOTP settings are missing")
		}
		code, err := j.totp.generate(time.Now())
		if err != nil {
			return nil, err
		}
		return []byte(code), nil
	}

	if _, err := fmt.Fprintf(output, "TOTP for %s (%s): ", j.name, j.proxy); err != nil {
		return nil, fmt.Errorf("write TOTP prompt: %w", err)
	}
	code, err := input.ReadSecret(ctx)
	if _, newlineErr := fmt.Fprintln(output); newlineErr != nil {
		clear(code)
		return nil, errors.Join(err, fmt.Errorf("finish TOTP prompt: %w", newlineErr))
	}
	if err != nil {
		clear(code)
		return nil, fmt.Errorf("read TOTP: %w", err)
	}
	if len(code) != 6 && len(code) != 8 {
		clear(code)
		return nil, errors.New("TOTP must contain 6 or 8 digits")
	}
	for _, character := range code {
		if character < '0' || character > '9' {
			clear(code)
			return nil, errors.New("TOTP must contain digits only")
		}
	}
	return code, nil
}

type promptKind uint8

const (
	promptPassword promptKind = iota + 1
	promptTOTP
)

// exchangePrompts handles prompts split across reads and answers each kind once.
// A successful secret callback transfers ownership of its result for clearing.
func exchangePrompts(
	ctx context.Context,
	terminal io.ReadWriter,
	output io.Writer,
	secret func(promptKind) ([]byte, error),
) error {
	buffer := make([]byte, 4096)
	pending := make([]byte, 0, 4096)
	passwordSent := false
	totpSent := false

	for {
		count, readErr := terminal.Read(buffer)
		if count > 0 {
			pending = append(pending, buffer[:count]...)

			kind, promptStart, found := detectPromptSuffix(pending)
			if found {
				if err := writeTerminalOutput(output, pending[:promptStart]); err != nil {
					return err
				}
				pending = pending[:0]

				switch kind {
				case promptPassword:
					if passwordSent {
						return errors.New("tsh requested the password more than once; refusing to retry automatically")
					}
					passwordSent = true
				case promptTOTP:
					if !passwordSent {
						return errors.New("tsh requested a TOTP before the password; refusing an unexpected prompt sequence")
					}
					if totpSent {
						return errors.New("tsh requested a TOTP more than once; refusing to retry automatically")
					}
					totpSent = true
				}

				value, err := secret(kind)
				if err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					clear(value)
					return err
				}
				if file, ok := terminal.(*os.File); ok {
					if err := disablePTYEcho(file); err != nil {
						clear(value)
						return fmt.Errorf("disable tsh terminal echo before answering prompt: %w", err)
					}
				}
				if err := writeSecret(terminal, value); err != nil {
					clear(value)
					return err
				}
				clear(value)
			} else {
				completeLines := bytes.LastIndexByte(pending, '\n') + 1
				if completeLines > 0 {
					if err := writeTerminalOutput(output, pending[:completeLines]); err != nil {
						return err
					}
					pending = append(pending[:0], pending[completeLines:]...)
				}
				if len(pending) > promptBufferLimit {
					overflow := len(pending) - promptBufferLimit
					if err := writeTerminalOutput(output, pending[:overflow]); err != nil {
						return err
					}
					pending = append(pending[:0], pending[overflow:]...)
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, syscall.EIO) {
				if err := writeTerminalOutput(output, pending); err != nil {
					return err
				}
				return nil
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return fmt.Errorf("read tsh terminal: %w", readErr)
		}
	}
}

func detectPrompt(buffer []byte) (promptKind, bool) {
	kind, _, found := detectPromptSuffix(buffer)
	return kind, found
}

func detectPromptSuffix(buffer []byte) (promptKind, int, bool) {
	end := len(buffer)
	for end > 0 && isASCIISpace(buffer[end-1]) {
		end--
	}
	if end == 0 {
		return 0, 0, false
	}

	start := bytes.LastIndexAny(buffer[:end], "\r\n") + 1
	line := trimPromptQueries(bytes.TrimSpace(buffer[start:end]))
	if !bytes.HasSuffix(line, []byte(":")) {
		// tsh offers OTP alongside a security key on a complete line, without
		// the colon used for OTP-only prompts. A key-only prompt needs no reply.
		if bytes.ContainsAny(buffer[end:], "\r\n") &&
			(bytes.EqualFold(line, []byte("Tap any security key or enter a code from a OTP device")) ||
				bytes.EqualFold(line, []byte("Tap any *registered* security key or enter a code from a *registered* OTP device"))) {
			return promptTOTP, start, true
		}
		return 0, 0, false
	}
	for _, prompt := range passwordPrompts {
		if hasPrefixFold(line, prompt) {
			return promptPassword, start, true
		}
	}
	for _, prompt := range codePrompts {
		if hasPrefixFold(line, prompt) {
			return promptTOTP, start, true
		}
	}
	return 0, 0, false
}

// Recent tsh clients query the background color and cursor position before
// their first prompt. Only consume these nonprinting prefixes at line start.
func trimPromptQueries(line []byte) []byte {
	for {
		switch {
		case bytes.HasPrefix(line, []byte("\x1b]11;?\x1b\\")):
			line = line[len("\x1b]11;?\x1b\\"):]
		case bytes.HasPrefix(line, []byte("\x1b]11;?\a")):
			line = line[len("\x1b]11;?\a"):]
		case bytes.HasPrefix(line, []byte("\x1b[6n")):
			line = line[len("\x1b[6n"):]
		default:
			return line
		}
	}
}

func hasPrefixFold(value, prefix []byte) bool {
	return len(value) >= len(prefix) && bytes.EqualFold(value[:len(prefix)], prefix)
}

func isASCIISpace(character byte) bool {
	switch character {
	case ' ', '\t', '\n', '\r', '\v', '\f':
		return true
	default:
		return false
	}
}

func writeTerminalOutput(output io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := output.Write(data)
		if err != nil {
			return fmt.Errorf("write tsh output: %w", err)
		}
		if written == 0 {
			return fmt.Errorf("write tsh output: %w", io.ErrShortWrite)
		}
		data = data[written:]
	}
	return nil
}

type teleportStatusFilter struct {
	output    io.Writer
	pending   []byte
	inProfile bool
}

func (f *teleportStatusFilter) Write(data []byte) (int, error) {
	length := len(data)
	for len(data) > 0 {
		lineEnd := bytes.IndexByte(data, '\n')
		if lineEnd < 0 {
			f.pending = append(f.pending, data...)
			if len(f.pending) > promptBufferLimit {
				if err := f.flushUnrecognized(); err != nil {
					return 0, err
				}
			}
			break
		}
		f.pending = append(f.pending, data[:lineEnd+1]...)
		if len(f.pending) > promptBufferLimit {
			if err := f.flushUnrecognized(); err != nil {
				return 0, err
			}
		} else if err := f.writeLine(f.pending); err != nil {
			return 0, err
		}
		f.pending = f.pending[:0]
		data = data[lineEnd+1:]
	}
	return length, nil
}

func (f *teleportStatusFilter) flush() error {
	if len(f.pending) == 0 {
		return nil
	}
	if err := f.writeLine(f.pending); err != nil {
		return err
	}
	f.pending = f.pending[:0]
	return nil
}

func (f *teleportStatusFilter) flushUnrecognized() error {
	// A long or unrecognized line is safer to show than to mistake for status.
	f.inProfile = false
	if err := writeTerminalOutput(f.output, f.pending); err != nil {
		return err
	}
	f.pending = f.pending[:0]
	return nil
}

func (f *teleportStatusFilter) writeLine(line []byte) error {
	if bytes.HasPrefix(line, []byte("> Profile URL:")) || bytes.HasPrefix(line, []byte("  Profile URL:")) {
		f.inProfile = true
		return nil
	}
	if f.inProfile {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			f.inProfile = false
			return nil
		}
		if bytes.HasPrefix(line, []byte("  ")) && isTeleportStatusField(trimmed) {
			return nil
		}
		// Keep unknown fields and diagnostics visible if Teleport changes its output.
		if !bytes.HasPrefix(line, []byte("  ")) {
			f.inProfile = false
		}
	}
	return writeTerminalOutput(f.output, line)
}

func isTeleportStatusField(line []byte) bool {
	for _, field := range []string{
		"Logged in as:", "Cluster:", "Roles:", "Traits:", "Logins:",
		"Kubernetes:", "Kubernetes cluster:", "Kubernetes groups:", "Kubernetes users:",
		"Valid until:", "Extensions:", "Active requests:", "Requests:",
	} {
		if bytes.HasPrefix(line, []byte(field)) {
			return true
		}
	}
	return false
}

func writeSecret(writer io.Writer, secret []byte) error {
	if err := validateTerminalSecret(secret); err != nil {
		return err
	}
	line := make([]byte, len(secret)+1)
	copy(line, secret)
	line[len(secret)] = '\n'
	defer clear(line)

	for len(line) > 0 {
		written, err := writer.Write(line)
		if err != nil {
			return fmt.Errorf("answer tsh prompt: %w", err)
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		line = line[written:]
	}
	return nil
}

func validateTerminalSecret(secret []byte) error {
	for _, character := range secret {
		if character < 0x20 || character == 0x7f {
			return errors.New("secret contains a terminal control character")
		}
	}
	return nil
}
