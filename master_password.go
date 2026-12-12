package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
)

func getKeePassPassword(
	ctx context.Context,
	source keepassPasswordSource,
	input secretInput,
	output io.Writer,
) ([]byte, error) {
	reader := keePassPasswordReader{
		platform: runtime.GOOS,
		source:   source,
		keychain: getPasswordFromKeychain,
		input:    input,
		output:   output,
	}
	return reader.read(ctx)
}

type keePassPasswordReader struct {
	platform string
	source   keepassPasswordSource
	keychain func(context.Context) ([]byte, error)
	input    secretInput
	output   io.Writer
}

func (r keePassPasswordReader) read(ctx context.Context) ([]byte, error) {
	if r.platform == "darwin" && r.source != keepassPasswordSourcePrompt {
		password, err := r.keychain(ctx)
		if err == nil && len(password) != 0 {
			return password, nil
		}
		clear(password)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err != nil {
			if _, writeErr := fmt.Fprintf(r.output, "macOS Keychain unavailable: %v\n", err); writeErr != nil {
				return nil, fmt.Errorf("report unavailable macOS Keychain: %w", writeErr)
			}
		}
	}

	if _, err := fmt.Fprint(r.output, "KeePass password: "); err != nil {
		return nil, fmt.Errorf("write KeePass password prompt: %w", err)
	}
	password, err := r.input.ReadSecret(ctx)
	if _, newlineErr := fmt.Fprintln(r.output); newlineErr != nil {
		clear(password)
		return nil, fmt.Errorf("finish KeePass password prompt: %w", newlineErr)
	}
	if err != nil {
		clear(password)
		return nil, fmt.Errorf("read KeePass password: %w", err)
	}
	if len(password) == 0 {
		clear(password)
		return nil, errors.New("KeePass password must not be empty")
	}
	return password, nil
}

func getPasswordFromKeychain(ctx context.Context) ([]byte, error) {
	command := exec.CommandContext(
		ctx,
		keychainCommand,
		"find-generic-password",
		"-s", keychainService,
		"-a", keychainAccount,
		"-w",
	)
	var output boundedKeychainOutput
	command.Stdout = &output
	err := command.Run()
	if output.exceeded {
		clear(output.data)
		return nil, fmt.Errorf("macOS Keychain password exceeds %d bytes", maxSecretLength)
	}
	if err != nil {
		clear(output.data)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("read KeePass password from macOS Keychain: %w", err)
	}
	return parseKeychainPassword(output.data)
}

var errKeychainOutputTooLarge = errors.New("keychain output is too large")

type boundedKeychainOutput struct {
	data     []byte
	exceeded bool
}

func (o *boundedKeychainOutput) Write(p []byte) (int, error) {
	// Leave room for the trailing CRLF printed by the security command.
	const maxOutputLength = maxSecretLength + 2
	if len(p) > maxOutputLength-len(o.data) {
		o.exceeded = true
		return 0, errKeychainOutputTooLarge
	}
	if o.data == nil {
		// All writes must share the same backing array so clear wipes every prefix.
		o.data = make([]byte, 0, maxOutputLength)
	}
	o.data = append(o.data, p...)
	return len(p), nil
}

func parseKeychainPassword(output []byte) ([]byte, error) {
	password := bytes.TrimRight(output, "\r\n")
	if len(password) == 0 {
		clear(output)
		return nil, errors.New("macOS Keychain returned an empty KeePass password")
	}
	if len(password) > maxSecretLength {
		clear(output)
		return nil, fmt.Errorf("macOS Keychain password exceeds %d bytes", maxSecretLength)
	}
	return password, nil
}
