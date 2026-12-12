package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

func run(ctx context.Context, input *os.File, output, errorOutput io.Writer) error {
	app := application{
		input:               input,
		output:              output,
		errorOutput:         errorOutput,
		readKeePassPassword: getKeePassPassword,
	}
	return app.run(ctx)
}

type application struct {
	input               *os.File
	output              io.Writer
	errorOutput         io.Writer
	readKeePassPassword func(context.Context, keepassPasswordSource, secretInput, io.Writer) ([]byte, error)
}

func (a application) run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("get home directory: %w", err)
	}
	configPath, created, err := ensureConfig(home, a.errorOutput)
	if err != nil {
		return err
	}
	if created {
		return nil
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}

	trustedGroupIDs, err := cfg.trustedExecutableGroupIDs()
	if err != nil {
		return err
	}
	selected, err := selectTeleport(ctx, a.input, a.errorOutput, cfg.FZFPath, cfg.Teleports, trustedGroupIDs...)
	if err != nil {
		if errors.Is(err, errSelectionCanceled) {
			return nil
		}
		return err
	}

	selectedTeleports := cfg.Teleports
	if !selected.all {
		selectedTeleports = cfg.Teleports[selected.index : selected.index+1]
	}
	selectedTeleports, pathErr := resolveLoginClients(ctx, selectedTeleports, cfg.TSHPath, trustedGroupIDs)
	if len(selectedTeleports) == 0 {
		return pathErr
	}
	return errors.Join(pathErr, a.login(ctx, cfg, selectedTeleports, selected.all))
}

func (a application) login(ctx context.Context, cfg config, selectedTeleports []teleport, all bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	secrets := terminalSecretInput{file: a.input}
	password, err := a.readKeePassPassword(ctx, cfg.KeePassPassword.Source, secrets, a.errorOutput)
	if err != nil {
		return err
	}
	defer clear(password)
	database, err := openKeePass(ctx, cfg.KeePassDB, password)
	clear(password)
	if err != nil {
		return err
	}

	jobs, prepareErr := prepareLoginJobs(ctx, database, selectedTeleports)
	lockErr := database.LockProtectedEntries()
	if lockErr != nil {
		lockErr = fmt.Errorf("lock protected KeePass entries: %w", lockErr)
	}
	canceled := ctx.Err()
	if canceled != nil && !errors.Is(prepareErr, canceled) {
		prepareErr = errors.Join(prepareErr, canceled)
	}
	if lockErr != nil || canceled != nil || (prepareErr != nil && !all) {
		for i := range jobs {
			jobs[i].clear()
		}
		return errors.Join(prepareErr, lockErr)
	}

	runner := loginRunner{
		input:          secrets,
		statusOutput:   a.output,
		terminalOutput: a.errorOutput,
		timeout:        cfg.loginTimeout(),
	}
	loginErr := runner.loginJobs(ctx, jobs, all)
	return errors.Join(prepareErr, loginErr)
}
