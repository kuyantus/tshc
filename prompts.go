package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const promptBufferLimit = 16 * 1024

var (
	passwordPrompts = [][]byte{
		[]byte("enter password"),
	}
	codePrompts = [][]byte{
		[]byte("enter your otp"),
		[]byte("enter an otp code"),
		[]byte("enter a code from a otp device"),
		[]byte("enter a code from an otp device"),
	}
)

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
