package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tobischo/gokeepasslib/v3"
)

type loginJob struct {
	tshPath    string
	name       string
	proxy      string
	username   string
	password   []byte
	totpSource totpSource
	totp       *totpSettings
	tshArgs    []string
}

func (j *loginJob) clear() {
	clear(j.password)
	if j.totp != nil {
		j.totp.clear()
	}
}

// prepareLoginJobs copies credentials so the database can be relocked before login.
// Successful jobs may accompany an error; callers must clear every returned job.
func prepareLoginJobs(ctx context.Context, database *gokeepasslib.Database, teleports []teleport) ([]loginJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	jobs := make([]loginJob, 0, len(teleports))
	resolver := newEntryResolver(database, teleports)
	var errs []error
	for _, tp := range teleports {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		job, err := resolver.prepareLoginJob(tp)
		if err != nil {
			errs = append(errs, fmt.Errorf("prepare %s (%s): %w", tp.Name, tp.Proxy, err))
			continue
		}
		jobs = append(jobs, job)
	}
	return jobs, errors.Join(errs...)
}

func (r entryResolver) prepareLoginJob(tp teleport) (loginJob, error) {
	entry, err := r.findEntry(tp.KeePassEntry)
	if err != nil {
		return loginJob{}, err
	}
	username := entry.GetContent("UserName")
	if username == "" {
		return loginJob{}, errors.New("KeePass entry has no UserName")
	}
	if containsControlCharacter(username) {
		return loginJob{}, errors.New("KeePass UserName must not contain control characters")
	}
	password := []byte(entry.GetPassword())
	if len(password) == 0 {
		return loginJob{}, errors.New("KeePass entry has no Password")
	}
	if err := validateTerminalSecret(password); err != nil {
		clear(password)
		return loginJob{}, fmt.Errorf("KeePass Password: %w", err)
	}

	job := loginJob{
		tshPath:    tp.TSHPath,
		name:       tp.Name,
		proxy:      tp.Proxy,
		username:   username,
		password:   password,
		totpSource: tp.TOTPSource,
		tshArgs:    append([]string(nil), tp.TSHArgs...),
	}
	if tp.TOTPSource == totpSourceKeePass {
		settings, err := parseTOTPSettings(entry.GetContent("otp"))
		if err != nil {
			job.clear()
			return loginJob{}, err
		}
		job.totp = &settings
	}
	return job, nil
}

type loginRunner struct {
	input          secretInput
	statusOutput   io.Writer
	terminalOutput io.Writer
	compactStatus  bool
	timeout        time.Duration
	login          func(context.Context, *loginJob) error
}

// loginJobs runs jobs in config order and clears their secrets on every exit,
// including jobs skipped after cancellation.
func (r loginRunner) loginJobs(ctx context.Context, jobs []loginJob, loginAll bool) error {
	r.compactStatus = loginAll
	defer func() {
		for i := range jobs {
			jobs[i].clear()
		}
	}()

	login := r.login
	if login == nil {
		login = r.loginOne
	}
	var errs []error
	for i := range jobs {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		job := &jobs[i]
		err := login(ctx, job)
		job.clear()
		if err != nil {
			err = fmt.Errorf("login to %s (%s): %w", job.name, job.proxy, err)
			errs = append(errs, err)
			if errors.Is(err, errOutputStalled) || errors.Is(err, errTerminalCleanup) {
				break
			}
		}
		if writeErr := r.reportStatus(ctx, job, err); writeErr != nil {
			errs = append(errs, fmt.Errorf("write login status: %w", writeErr))
			break
		}
		if ctx.Err() != nil && err != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// An unread status pipe must not keep the remaining jobs' credentials alive.
func (r loginRunner) reportStatus(ctx context.Context, job *loginJob, loginErr error) error {
	if !r.compactStatus && loginErr != nil {
		return nil
	}
	if r.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.timeout)
		defer cancel()
	}
	out := loginOutput(ctx, r.statusOutput)
	if !r.compactStatus {
		_, err := fmt.Fprintln(out, "Switched context to", job.proxy)
		return err
	}
	status := "ok"
	if loginErr != nil {
		status = "failed"
	}
	_, err := fmt.Fprintf(out, "==> %s (%s): %s\n", job.name, job.proxy, status)
	return err
}
