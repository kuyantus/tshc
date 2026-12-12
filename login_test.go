package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
)

type staticSecretInput struct {
	values [][]byte
	err    error
}

func (i *staticSecretInput) ReadSecret(context.Context) ([]byte, error) {
	if i.err != nil {
		return nil, i.err
	}
	if len(i.values) == 0 {
		return nil, io.EOF
	}
	value := append([]byte(nil), i.values[0]...)
	i.values = i.values[1:]
	return value, nil
}

type scriptedTerminal struct {
	reads  [][]byte
	writes bytes.Buffer
}

func (s *scriptedTerminal) Read(buffer []byte) (int, error) {
	if len(s.reads) == 0 {
		return 0, io.EOF
	}
	chunk := s.reads[0]
	s.reads = s.reads[1:]
	return copy(buffer, chunk), nil
}

func (s *scriptedTerminal) Write(buffer []byte) (int, error) {
	return s.writes.Write(buffer)
}

func TestExchangePromptsHandlesSplitAndModernPrompts(t *testing.T) {
	t.Parallel()

	terminal := &scriptedTerminal{reads: [][]byte{
		[]byte("Teleport client notice\r\n"),
		[]byte("Enter pass"),
		[]byte("word for Teleport user alice:\r\n"),
		[]byte("Enter an OTP code "),
		[]byte("from a device:\r\n"),
		[]byte("Login successful\r\n"),
	}}
	var output bytes.Buffer
	err := exchangePrompts(context.Background(), terminal, &output, func(kind promptKind) ([]byte, error) {
		switch kind {
		case promptPassword:
			return []byte("password"), nil
		case promptTOTP:
			return []byte("123456"), nil
		default:
			t.Fatalf("unexpected prompt kind %d", kind)
			return nil, nil
		}
	})
	if err != nil {
		t.Fatalf("exchangePrompts() error = %v", err)
	}
	if got, want := terminal.writes.String(), "password\n123456\n"; got != want {
		t.Errorf("terminal writes = %q, want %q", got, want)
	}
	if got := output.String(); !strings.Contains(got, "Login successful") {
		t.Errorf("output = %q, want tsh output", got)
	}
	for _, hidden := range []string{"Enter password", "alice", "Enter an OTP code"} {
		if strings.Contains(output.String(), hidden) {
			t.Errorf("output = %q, want prompt fragment %q hidden", output.String(), hidden)
		}
	}
	if got := output.String(); !strings.Contains(got, "Teleport client notice") {
		t.Errorf("output = %q, want non-prompt tsh output preserved", got)
	}
}

func TestExchangePromptsFlushesPartialOutputAtEOF(t *testing.T) {
	t.Parallel()

	terminal := &scriptedTerminal{reads: [][]byte{[]byte("Authentication failed")}}
	var output bytes.Buffer
	if err := exchangePrompts(context.Background(), terminal, &output, func(promptKind) ([]byte, error) {
		t.Fatal("secret callback called without a prompt")
		return nil, nil
	}); err != nil {
		t.Fatalf("exchangePrompts() error = %v", err)
	}
	if got, want := output.String(), "Authentication failed"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestTeleportLoginPromptCompatibility(t *testing.T) {
	t.Parallel()

	// Local-login prompts in upstream lib/client/api.go and lib/client/mfa
	// at v13.4.0, v16.4.7 and v18.11.10. Preserve the wording used by tsh.
	for _, otp := range []string{
		"Enter your OTP token: ",
		"Enter an OTP code from a device: ",
		"Enter an OTP code from a *registered* device: ",
		"Tap any security key or enter a code from a OTP device\r\n",
		"Tap any *registered* security key or enter a code from a *registered* OTP device\n",
	} {
		t.Run(strings.TrimSpace(otp), func(t *testing.T) {
			t.Parallel()
			terminal := &scriptedTerminal{reads: [][]byte{[]byte("Enter password for Teleport user alice: ")}}
			// A PTY can split even the final terminator into separate reads.
			for i := range len(otp) {
				terminal.reads = append(terminal.reads, []byte{otp[i]})
			}
			err := exchangePrompts(t.Context(), terminal, io.Discard, func(kind promptKind) ([]byte, error) {
				if kind == promptPassword {
					return []byte("fixture-password"), nil
				}
				return []byte("123456"), nil
			})
			if err != nil || terminal.writes.String() != "fixture-password\n123456\n" {
				t.Fatalf("unexpected prompt exchange: writes=%q, err=%v", terminal.writes.String(), err)
			}
		})
	}
}

func TestTsh18TerminalQueriesBeforePassword(t *testing.T) {
	t.Parallel()

	// Captured before the local password prompt from the Linux v18.11.10 binary.
	for _, ending := range []string{"\x1b\\", "\a"} {
		terminal := &scriptedTerminal{reads: [][]byte{
			[]byte("\x1b]11;"), []byte("?" + ending + "\x1b["),
			[]byte("6nEnter password for Teleport user fixture: "),
		}}
		var output bytes.Buffer
		err := exchangePrompts(t.Context(), terminal, &output, func(kind promptKind) ([]byte, error) {
			if kind != promptPassword {
				t.Fatalf("unexpected prompt %v", kind)
			}
			return []byte("fixture-password"), nil
		})
		if err != nil || terminal.writes.String() != "fixture-password\n" || output.Len() != 0 {
			t.Fatalf("prompt exchange: writes=%q, output=%q, err=%v", terminal.writes.String(), output.String(), err)
		}
	}
}

func TestExchangePromptsPrivatePTYClosesWhileReadingSecret(t *testing.T) {
	t.Parallel()

	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = master.Close()
		_ = slave.Close()
	})
	if _, err := slave.Write([]byte("Enter password: ")); err != nil {
		t.Fatal(err)
	}
	value := []byte("fixture")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err = exchangePrompts(ctx, master, io.Discard, func(promptKind) ([]byte, error) {
		// Cancellation can close the PTY while the user is entering a secret.
		cancel()
		return value, master.Close()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("exchangePrompts() error = %v, want context cancellation", err)
	}
	if !bytes.Equal(value, make([]byte, len(value))) {
		t.Fatal("secret buffer was not cleared")
	}
}

func TestExchangePromptsRejectsAutomaticRetry(t *testing.T) {
	t.Parallel()

	terminal := &scriptedTerminal{reads: [][]byte{
		[]byte("Enter password:\n"),
		[]byte("Authentication failed\nEnter password:\n"),
	}}
	err := exchangePrompts(context.Background(), terminal, io.Discard, func(promptKind) ([]byte, error) {
		return []byte("password"), nil
	})
	if err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("exchangePrompts() error = %v, want retry rejection", err)
	}
	if got, want := terminal.writes.String(), "password\n"; got != want {
		t.Errorf("terminal writes = %q, want %q", got, want)
	}
}

func TestDetectPromptRequiresCurrentPromptLine(t *testing.T) {
	t.Parallel()

	for _, message := range [][]byte{
		[]byte("ERROR: do not enter password here:\n"),
		[]byte("documentation says enter an OTP code from a device:\n"),
		[]byte("Enter password appears in an incomplete sentence"),
		[]byte("Tap any security key\r\n"),
		[]byte("Tap any security key or enter a code from a OTP device"),
		[]byte("Tap any security key or enter a code from a OTP device if instructed\r\n"),
		[]byte("Tap any *new* security key or enter a code from a *new* OTP device\r\n"),
		[]byte("notice: \x1b[6nEnter password: "),
		[]byte("\x1b]0;custom title\aEnter password: "),
	} {
		if kind, found := detectPrompt(message); found {
			t.Errorf("detectPrompt(%q) = %d, true; want no prompt", message, kind)
		}
	}
}

func TestLoginJobReadsPromptTOTP(t *testing.T) {
	t.Parallel()

	job := loginJob{name: "production", proxy: "teleport.example.com", totpSource: totpSourcePrompt}
	input := &staticSecretInput{values: [][]byte{[]byte("123456")}}
	var output bytes.Buffer
	code, err := job.readTOTP(context.Background(), input, &output)
	if err != nil {
		t.Fatalf("readTOTP() error = %v", err)
	}
	defer clear(code)
	if got := string(code); got != "123456" {
		t.Errorf("readTOTP() = %q, want 123456", got)
	}
	if got := output.String(); !strings.Contains(got, "production (teleport.example.com)") {
		t.Errorf("prompt = %q, want cluster identity", got)
	}
}

func TestLoginJobRejectsInvalidPromptTOTP(t *testing.T) {
	t.Parallel()

	for _, code := range []string{"12345", "123456789", "123abc"} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			job := loginJob{name: "test", proxy: "example.com", totpSource: totpSourcePrompt}
			input := &staticSecretInput{values: [][]byte{[]byte(code)}}
			_, err := job.readTOTP(context.Background(), input, io.Discard)
			if err == nil {
				t.Fatalf("readTOTP(%q) succeeded, want error", code)
			}
		})
	}
}

func TestLoginOneWithPTY(t *testing.T) {
	directory := t.TempDir()
	tshPath := filepath.Join(directory, "tsh")
	script := `#!/bin/sh
stty echo
printf 'Enter password: '
IFS= read -r password
[ "$password" = 'password' ] || exit 10
stty echo
printf 'Enter an OTP code from a device: '
IFS= read -r code
[ "$code" = '123456' ] || exit 11
printf 'Login successful\n'
`
	if err := writeTestExecutable(tshPath, script); err != nil {
		t.Fatal(err)
	}

	job := loginJob{
		tshPath:    tshPath,
		name:       "production",
		proxy:      "teleport.example.com",
		username:   "alice",
		password:   []byte("password"),
		totpSource: totpSourcePrompt,
	}
	var output bytes.Buffer
	runner := loginRunner{
		input:          &staticSecretInput{values: [][]byte{[]byte("123456")}},
		terminalOutput: &output,
		timeout:        10 * time.Second,
	}
	err := runner.loginOne(context.Background(), &job)
	if err != nil {
		t.Fatalf("loginOne() error = %v; output = %q", err, output.String())
	}
	if !strings.Contains(output.String(), "Login successful") {
		t.Errorf("output = %q, want successful login", output.String())
	}
	if !strings.Contains(output.String(), "TOTP for production (teleport.example.com):") {
		t.Errorf("output = %q, want tshc manual TOTP prompt", output.String())
	}
	for _, hidden := range []string{"Enter password", "Enter an OTP code"} {
		if strings.Contains(output.String(), hidden) {
			t.Errorf("output = %q, want raw tsh prompt %q hidden", output.String(), hidden)
		}
	}
	if strings.Contains(output.String(), "password\r\n") || strings.Contains(output.String(), "123456") {
		t.Errorf("output leaks a secret: %q", output.String())
	}
}

func TestLoginOnePreservesPromptErrors(t *testing.T) {
	for _, test := range []struct {
		name    string
		script  string
		input   secretInput
		wantErr string
	}{
		{
			name: "invalid TOTP",
			script: `printf 'Enter password: '
IFS= read -r password
printf 'Enter your OTP: '
IFS= read -r code
`,
			input:   &staticSecretInput{values: [][]byte{[]byte("123abc")}},
			wantErr: "TOTP must contain digits only",
		},
		{
			name: "repeated password prompt",
			script: `printf 'Enter password: '
IFS= read -r password
printf 'Enter password: '
IFS= read -r password
`,
			wantErr: "password more than once",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			tshPath := filepath.Join(t.TempDir(), "tsh")
			if err := writeTestExecutable(tshPath, "#!/bin/sh\n"+test.script); err != nil {
				t.Fatal(err)
			}
			runner := loginRunner{
				input:          test.input,
				terminalOutput: io.Discard,
				timeout:        5 * time.Second,
			}
			job := loginJob{tshPath: tshPath, password: []byte("password"), totpSource: totpSourcePrompt}
			err := runner.loginOne(context.Background(), &job)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("loginOne() error = %v, want %q", err, test.wantErr)
			}
		})
	}
}

func TestWriteSecretRejectsTerminalControlsBeforeWriting(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name    string
		control byte
	}{
		{"newline", '\n'}, {"carriage return", '\r'}, {"NUL", 0},
		{"interrupt", 3}, {"erase line", 21}, {"DEL", 127},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			secret := append([]byte("secret-prefix"), test.control)
			secret = append(secret, []byte("secret-suffix")...)
			var output bytes.Buffer
			err := writeSecret(&output, secret)
			if err == nil {
				t.Fatal("writeSecret() succeeded for a terminal control character")
			}
			if output.Len() != 0 {
				t.Fatal("writeSecret() wrote part of a rejected secret")
			}
			if strings.Contains(err.Error(), "secret-prefix") || strings.Contains(err.Error(), "secret-suffix") {
				t.Fatal("writeSecret() error exposes the rejected secret")
			}
		})
	}
}

func TestWriteSecretAcceptsPrintableUnicode(t *testing.T) {
	t.Parallel()
	secret := []byte("пароль-café-🔐")
	var output bytes.Buffer
	if err := writeSecret(&output, secret); err != nil {
		t.Fatalf("writeSecret() error = %v", err)
	}
	if got := output.String(); got != string(secret)+"\n" {
		t.Fatalf("writeSecret() output = %q, want the complete secret and newline", got)
	}
}

func TestLoginJobsHidesRepeatedTeleportStatuses(t *testing.T) {
	directory := t.TempDir()
	tshPath := filepath.Join(directory, "tsh")
	script := `#!/bin/sh
printf 'Teleport client notice\n'
printf '> Profile URL: https://first.example.com:443\n'
printf '  Logged in as: alice\n'
printf '  Cluster: first\n\n'
printf 'WARNING: session expires soon\n'
printf '  Profile URL: https://second.example.com:443\n'
printf '  Logged in as: alice\n'
printf '  Cluster: second\n\n'
`
	if err := writeTestExecutable(tshPath, script); err != nil {
		t.Fatal(err)
	}

	jobs := []loginJob{
		{tshPath: tshPath, name: "first", proxy: "first.example.com", username: "alice"},
		{tshPath: tshPath, name: "second", proxy: "second.example.com", username: "alice"},
	}
	var terminalOutput bytes.Buffer
	var statusOutput bytes.Buffer
	runner := loginRunner{
		terminalOutput: &terminalOutput,
		statusOutput:   &statusOutput,
		timeout:        10 * time.Second,
	}
	if err := runner.loginJobs(context.Background(), jobs, true); err != nil {
		t.Fatalf("loginJobs() error = %v", err)
	}
	if got := terminalOutput.String(); strings.Contains(got, "Profile URL:") || strings.Contains(got, "Logged in as:") || strings.Contains(got, "Cluster:") {
		t.Errorf("terminal output still includes repeated status: %q", got)
	}
	for _, message := range []string{"Teleport client notice", "WARNING: session expires soon"} {
		if !strings.Contains(terminalOutput.String(), message) {
			t.Errorf("terminal output = %q, want %q", terminalOutput.String(), message)
		}
	}
	for _, message := range []string{"first (first.example.com): ok", "second (second.example.com): ok"} {
		if !strings.Contains(statusOutput.String(), message) {
			t.Errorf("status output = %q, want %q", statusOutput.String(), message)
		}
	}
}

func TestLoginJobsKeepsTeleportStatusForSingleSelection(t *testing.T) {
	directory := t.TempDir()
	tshPath := filepath.Join(directory, "tsh")
	script := `#!/bin/sh
printf '> Profile URL: https://only.example.com:443\n'
printf '  Logged in as: alice\n'
printf '  Cluster: only\n'
`
	if err := writeTestExecutable(tshPath, script); err != nil {
		t.Fatal(err)
	}

	var terminalOutput bytes.Buffer
	var statusOutput bytes.Buffer
	runner := loginRunner{
		terminalOutput: &terminalOutput,
		statusOutput:   &statusOutput,
		timeout:        10 * time.Second,
	}
	jobs := []loginJob{{tshPath: tshPath, name: "only", proxy: "only.example.com", username: "alice"}}
	if err := runner.loginJobs(context.Background(), jobs, false); err != nil {
		t.Fatalf("loginJobs() error = %v", err)
	}
	if got := terminalOutput.String(); !strings.Contains(got, "Profile URL: https://only.example.com:443") {
		t.Errorf("terminal output = %q, want detailed status", got)
	}
	if got := statusOutput.String(); !strings.Contains(got, "Switched context to only.example.com") {
		t.Errorf("status output = %q, want switched-context message", got)
	}
}

func TestTeleportStatusFilterPreservesUnknownOutput(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	filter := teleportStatusFilter{output: &output}
	for _, chunk := range []string{
		"Client notice\r\n> Profile ",
		"URL: https://old.example.com:443\r\n  Logged in as: alice\r\n",
		"  New field: keep this\r\n  WARNING: check access\r\n",
		"ERROR: access denied\r\n",
		"\r\nAuthentication complete",
	} {
		if _, err := filter.Write([]byte(chunk)); err != nil {
			t.Fatalf("Write(%q) error = %v", chunk, err)
		}
	}
	if err := filter.flush(); err != nil {
		t.Fatalf("flush() error = %v", err)
	}
	got := output.String()
	for _, message := range []string{"Client notice", "New field: keep this", "WARNING: check access", "ERROR: access denied", "Authentication complete"} {
		if !strings.Contains(got, message) {
			t.Errorf("output = %q, want %q", got, message)
		}
	}
	if strings.Contains(got, "Profile URL:") || strings.Contains(got, "Logged in as:") {
		t.Errorf("output = %q, want recognized status hidden", got)
	}
}

func TestLoginOneTimeoutKillsPTYProcessGroup(t *testing.T) {
	directory := t.TempDir()
	tshPath := filepath.Join(directory, "tsh")
	script := `#!/bin/sh
trap '' HUP TERM
(trap '' HUP TERM; sleep 30) &
printf 'waiting forever\n'
wait
`
	if err := writeTestExecutable(tshPath, script); err != nil {
		t.Fatal(err)
	}

	runner := loginRunner{
		input:          &staticSecretInput{},
		terminalOutput: io.Discard,
		timeout:        100 * time.Millisecond,
	}
	started := time.Now()
	err := runner.loginOne(context.Background(), &loginJob{tshPath: tshPath, proxy: "example.com", username: "alice"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("loginOne() error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("loginOne() returned after %v, timeout was not enforced", elapsed)
	}
}

// Keep tests that create and immediately execute a fixture sequential.
// A concurrent fork can briefly inherit its writable descriptor before exec,
// causing Linux to reject the fixture with ETXTBSY.
func writeTestExecutable(path, content string) error {
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o700) // #nosec G302 -- the owner-only test fixture must be executable.
}

type waitForCancelInput struct{ ready string }

func (i *waitForCancelInput) ReadSecret(ctx context.Context) ([]byte, error) {
	if err := os.WriteFile(i.ready, nil, 0o600); err != nil {
		return nil, err
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestLoginOneCancelsOTPWhenClientExits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsh")
	const client = `#!/bin/sh
printf 'Enter password: '
read -r pass
printf 'Enter your OTP: '
while [ ! -f "$0.ready" ]; do sleep 0.02; done
exit 17
`
	if err := writeTestExecutable(path, client); err != nil {
		t.Fatal(err)
	}
	in := &waitForCancelInput{ready: path + ".ready"}
	r := loginRunner{input: in, terminalOutput: io.Discard, timeout: 5 * time.Second}
	start := time.Now()
	err := r.loginOne(t.Context(), &loginJob{tshPath: path, password: []byte("fixture"), totpSource: totpSourcePrompt})
	t.Logf("waited %v, error: %v", time.Since(start), err)
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok || exit.ExitCode() != 17 || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expected exit code 17 during manual OTP")
	}
}

// Cancel after the helper has opened the slave in a separate session.
// Measuring from process startup would make this depend on CI startup time.
type cancelAfterReady struct {
	bytes.Buffer
	cancel context.CancelFunc
	ready  time.Time
}

func (w *cancelAfterReady) Write(p []byte) (int, error) {
	n, err := w.Buffer.Write(p)
	if w.ready.IsZero() && strings.Contains(w.String(), "ready") {
		w.ready = time.Now()
		time.AfterFunc(100*time.Millisecond, w.cancel)
	}
	return n, err
}

func TestLoginOneCancelsWithInheritedPTY(t *testing.T) {
	if os.Getenv("TSHC_FIXTURE_CHILD") == "yes" {
		c := exec.Command("/bin/sleep", "2")
		c.Stdout = os.Stdout
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		fmt.Println("ready")
		time.Sleep(4 * time.Second)
		return
	}
	path := filepath.Join(t.TempDir(), "tsh")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TSHC_FIXTURE_CHILD", "yes")
	t.Setenv("TSHC_TEST_BINARY", exe)
	if err := writeTestExecutable(path, "#!/bin/sh\nexec \"$TSHC_TEST_BINARY\" -test.run=^TestLoginOneCancelsWithInheritedPTY$\n"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &cancelAfterReady{cancel: cancel}
	r := loginRunner{terminalOutput: out, timeout: 10 * time.Second}
	err = r.loginOne(ctx, &loginJob{tshPath: path})
	if out.ready.IsZero() || !errors.Is(err, context.Canceled) || time.Since(out.ready) > time.Second {
		t.Fatalf("cancel with inherited PTY: %v, output %q", err, out.String())
	}
}

func TestLoginOneClearsOriginalPasswordAfterReply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsh")
	if err := writeTestExecutable(path, "#!/bin/sh\nprintf 'Enter password: '\nread -r pass\n"); err != nil {
		t.Fatal(err)
	}
	pass := []byte("fixture")
	job := loginJob{tshPath: path, password: pass}
	r := loginRunner{terminalOutput: io.Discard, timeout: 2 * time.Second}
	if err := r.loginOne(t.Context(), &job); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pass, make([]byte, len(pass))) {
		t.Fatal("original password buffer still present after reply")
	}
}
