package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"
)

func TestApplicationRunEndToEnd(t *testing.T) {
	home := trustedTempDir(t)
	configDirectory := filepath.Join(home, configDirName)
	if err := os.Mkdir(configDirectory, 0o700); err != nil {
		t.Fatal(err)
	}

	const (
		masterPassword   = "master-password-fixture"
		teleportPassword = "teleport-password-fixture"
		totpSecret       = "JBSWY3DPEHPK3PXP" // #nosec G101 -- public TOTP test vector, not a credential.
	)
	databasePath := filepath.Join(home, "passwords.kdbx")
	entry := keepassEntry(teleportPassword)
	entry.Values = append(entry.Values, gokeepasslib.ValueData{
		Key: "otp",
		Value: gokeepasslib.V{
			Content: "otpauth://totp/Teleport:alice?secret=" + totpSecret,
		},
	})
	writeTestKeePassDatabase(t, databasePath, masterPassword, entry)

	binDirectory := filepath.Join(home, "bin")
	if err := os.Mkdir(binDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	fzfPath := filepath.Join(binDirectory, "fzf")
	if err := writeTestExecutable(fzfPath, "#!/bin/sh\nprintf '1\\tproduction (teleport.example.com)\\n'\n"); err != nil {
		t.Fatal(err)
	}
	tshPath := filepath.Join(binDirectory, "tsh")
	tshScript := `#!/bin/sh
stty echo
printf 'Enter password: '
IFS= read -r password
[ "$password" = 'teleport-password-fixture' ] || exit 10
stty echo
printf 'Enter an OTP code from a device: '
IFS= read -r code
case "$code" in
  [0-9][0-9][0-9][0-9][0-9][0-9]) ;;
  *) exit 11 ;;
esac
printf 'Login successful\n'
`
	if err := writeTestExecutable(tshPath, tshScript); err != nil {
		t.Fatal(err)
	}

	configYAML := fmt.Sprintf(`keepass_db: %q
login_timeout: 10s
tsh_path: %q
fzf_path: %q
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: production
    totp_source: keepass
`, databasePath, tshPath, fzfPath)
	configPath := filepath.Join(configDirectory, configFileName)
	if err := os.WriteFile(configPath, []byte(configYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", home)
	providedPassword := []byte(masterPassword)
	var output bytes.Buffer
	var terminalOutput bytes.Buffer
	app := application{
		output:      &output,
		errorOutput: &terminalOutput,
		readKeePassPassword: func(context.Context, keepassPasswordSource, secretInput, io.Writer) ([]byte, error) {
			return providedPassword, nil
		},
	}
	if err := app.run(context.Background()); err != nil {
		t.Fatalf("run() error = %v; output = %q; terminal output = %q", err, output.String(), terminalOutput.String())
	}
	if got := output.String(); !strings.Contains(got, "Switched context to teleport.example.com") {
		t.Errorf("output = %q, want switched-context status", got)
	}
	if got := terminalOutput.String(); !strings.Contains(got, "Login successful") {
		t.Errorf("terminal output = %q, want successful login", got)
	}
	combinedOutput := output.String() + terminalOutput.String()
	for _, secret := range []string{masterPassword, teleportPassword, totpSecret} {
		if strings.Contains(combinedOutput, secret) {
			t.Errorf("application output exposes secret %q", secret)
		}
	}
	for _, value := range providedPassword {
		if value != 0 {
			t.Fatal("application did not clear the KeePass password")
		}
	}
}

func TestApplicationFirstRunStopsAfterCreatingConfig(t *testing.T) {
	home := trustedTempDir(t)
	t.Setenv("HOME", home)

	var output bytes.Buffer
	app := application{
		output:      io.Discard,
		errorOutput: &output,
		readKeePassPassword: func(context.Context, keepassPasswordSource, secretInput, io.Writer) ([]byte, error) {
			t.Fatal("first run attempted to read the KeePass password")
			return nil, nil
		},
	}
	if err := app.run(context.Background()); err != nil {
		t.Fatalf("first run error = %v", err)
	}
	configPath := filepath.Join(home, configDirName, configFileName)
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("created config: %v", err)
	}
	if got := output.String(); !strings.Contains(got, configPath) || !strings.Contains(got, "edit it") {
		t.Errorf("first-run output = %q, want edit instruction", got)
	}
}

func TestApplicationSelectsClientForEachCluster(t *testing.T) {
	home := trustedTempDir(t)
	t.Setenv("HOME", home)
	dir := filepath.Join(home, configDirName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	selector := filepath.Join(home, "fzf")
	if err := writeTestExecutable(selector, "#!/bin/sh\nhead -n 1\n"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"default", "custom"} {
		script := "#!/bin/sh\nprintf '%s %s\\n' " + name + " \"$*\"\n"
		if err := writeTestExecutable(filepath.Join(home, name), script); err != nil {
			t.Fatal(err)
		}
	}
	vault := filepath.Join(home, "fixture.kdbx")
	writeTestKeePassDatabase(t, vault, "fixture-master", keepassEntry("fixture-secret"))
	cfg := fmt.Sprintf(`keepass_db: %q
fzf_path: %q
tsh_path: %q
teleports:
  - {name: one, proxy: one.invalid, keepass_entry: production, totp_source: prompt}
  - {name: missing, proxy: missing.invalid, keepass_entry: production, totp_source: prompt, tsh_path: %q}
  - {name: two, proxy: two.invalid, keepass_entry: production, totp_source: prompt, tsh_path: %q}
`, vault, selector, filepath.Join(home, "default"), filepath.Join(home, "absent"), filepath.Join(home, "custom"))
	if err := os.WriteFile(filepath.Join(dir, configFileName), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var messages bytes.Buffer
	app := application{
		output: io.Discard, errorOutput: &messages,
		readKeePassPassword: func(context.Context, keepassPasswordSource, secretInput, io.Writer) ([]byte, error) {
			return []byte("fixture-master"), nil
		},
	}
	err := app.run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "select tsh for missing") {
		t.Fatalf("batch error = %v, want explicit missing-client error", err)
	}
	want := "default login --proxy=one.invalid --user=alice\ncustom login --proxy=two.invalid --user=alice\n"
	if got := strings.ReplaceAll(messages.String(), "\r\n", "\n"); got != want {
		t.Errorf("client invocations = %q, want %q", got, want)
	}
}

func TestRunTreatsCanceledSelectionAsSuccess(t *testing.T) {
	home := trustedTempDir(t)
	configDirectory := filepath.Join(home, configDirName)
	if err := os.Mkdir(configDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	binDirectory := filepath.Join(home, "bin")
	if err := os.Mkdir(binDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	fzfPath := filepath.Join(binDirectory, "fzf")
	if err := writeTestExecutable(fzfPath, "#!/bin/sh\nexit 130\n"); err != nil {
		t.Fatal(err)
	}

	configYAML := fmt.Sprintf(`keepass_db: /does/not/need/to/exist.kdbx
fzf_path: %q
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: production
`, fzfPath)
	if err := os.WriteFile(filepath.Join(configDirectory, configFileName), []byte(configYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", home)
	var output bytes.Buffer
	var errorOutput bytes.Buffer
	if err := run(context.Background(), nil, &output, &errorOutput); err != nil {
		t.Fatalf("run() error = %v, want canceled selection to exit successfully", err)
	}
	if output.Len() != 0 || errorOutput.Len() != 0 {
		t.Errorf("run() output = %q / %q, want no output", output.String(), errorOutput.String())
	}
}

func TestPrepareLoginJobsIndexedGroup(t *testing.T) {
	t.Parallel()

	database := benchmarkDatabase(12)
	group := database.Content.Root.Groups[0]
	group.Name = "East"
	group.Entries = append(group.Entries, group.Entries[2], group.Entries[2])
	westEntry := keepassEntry("west-fixture")
	for i := range westEntry.Values {
		if westEntry.Values[i].Key == "Title" {
			westEntry.Values[i].Value.Content = "entry-0"
		}
	}
	west := gokeepasslib.Group{Name: "West", Entries: []gokeepasslib.Entry{westEntry}}
	database.Content.Root.Groups = []gokeepasslib.Group{{Groups: []gokeepasslib.Group{group, west}}}

	paths := []string{
		"/East/entry-0/", "East/entry-2", "West/entry-0", "East/missing", "East/entry-0",
		"East/entry-5", "East/entry-6", "East/entry-7", "East/entry-8", "East//entry-9",
	}
	var selected []teleport
	for _, path := range paths {
		selected = append(selected, teleport{Name: path, KeePassEntry: path, TOTPSource: totpSourcePrompt})
	}
	jobs, err := prepareLoginJobs(t.Context(), database, selected)
	defer func() {
		for i := range jobs {
			jobs[i].clear()
		}
	}()
	if err == nil {
		t.Fatal("expected errors for ambiguous, missing and malformed paths")
	}
	for _, want := range []string{"ambiguous KeePass entry", "not found", "empty component"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
	want := []string{paths[0], paths[2], paths[4], paths[5], paths[6], paths[7], paths[8]}
	if len(jobs) != len(want) {
		t.Fatalf("got %d jobs, want %d", len(jobs), len(want))
	}
	for i := range want {
		if jobs[i].name != want[i] {
			t.Errorf("job %d = %q, want %q", i, jobs[i].name, want[i])
		}
	}
	jobs[0].clear()
	if string(jobs[2].password) != "fixture-password" || string(jobs[1].password) != "west-fixture" {
		t.Error("repeated references must own independent copies of the correct group's credential")
	}
}

func TestPrepareLoginJobTOTPSource(t *testing.T) {
	t.Parallel()

	entry := keepassEntry("password")
	database := &gokeepasslib.Database{Content: &gokeepasslib.DBContent{Root: &gokeepasslib.RootData{
		Groups: []gokeepasslib.Group{{Name: "Root", Entries: []gokeepasslib.Entry{entry}}},
	}}}

	promptJob, err := (entryResolver{database: database}).prepareLoginJob(teleport{
		Name:         "production",
		Proxy:        "teleport.example.com",
		KeePassEntry: "production",
		TOTPSource:   totpSourcePrompt,
	})
	if err != nil {
		t.Fatalf("prepareLoginJob(prompt) error = %v", err)
	}
	t.Cleanup(promptJob.clear)
	if promptJob.totp != nil {
		t.Fatal("prompt job unexpectedly contains KeePass TOTP settings")
	}

	_, err = (entryResolver{database: database}).prepareLoginJob(teleport{
		Name:         "production",
		Proxy:        "teleport.example.com",
		KeePassEntry: "production",
		TOTPSource:   totpSourceKeePass,
	})
	if err == nil {
		t.Fatal("prepareLoginJob(keepass) succeeded without otp field")
	}
}

func TestPrepareLoginJobRejectsTerminalControls(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, field, value string
	}{
		{"password newline", "Password", "private\n123456"},
		{"password erase", "Password", "private\x15value"},
		{"username escape", "UserName", "alice\x1b[2J"},
		{"username C1", "UserName", "alice\u009b2J"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			entry := keepassEntry("password")
			for i := range entry.Values {
				if entry.Values[i].Key == test.field {
					entry.Values[i].Value.Content = test.value
				}
			}
			database := gokeepasslib.NewDatabase()
			database.Content.Root.Groups = []gokeepasslib.Group{{Entries: []gokeepasslib.Entry{entry}}}
			job, err := (entryResolver{database: database}).prepareLoginJob(teleport{KeePassEntry: "production", TOTPSource: totpSourcePrompt})
			defer job.clear()
			if err == nil || !strings.Contains(err.Error(), "control character") {
				t.Fatalf("prepareLoginJob() error = %v, want terminal-control rejection", err)
			}
			if strings.Contains(err.Error(), test.value) {
				t.Fatal("validation error exposed a credential")
			}
		})
	}
}

func TestResolveExecutableRejectsWritableParent(t *testing.T) {
	t.Parallel()

	directory := filepath.Join(trustedTempDir(t), "writable")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "tsh")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil { // #nosec G302 -- executable fixture is owner-only.
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o777); err != nil { // #nosec G302 -- intentionally insecure fixture.
		t.Fatal(err)
	}

	_, err := resolveExecutable("tsh", path)
	if err == nil || !strings.Contains(err.Error(), "parent directory") {
		t.Fatalf("resolveExecutable() error = %v, want writable-parent rejection", err)
	}
}

func TestResolveExecutableRejectsGroupWritableAncestor(t *testing.T) {
	t.Parallel()

	directory := filepath.Join(trustedTempDir(t), "homebrew-cellar")
	binDirectory := filepath.Join(directory, "package", "bin")
	if err := os.MkdirAll(binDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(binDirectory, "fzf")
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil { // #nosec G302 -- executable fixture is owner-only.
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o775); err != nil { // #nosec G302 -- models a user-owned Homebrew Cellar.
		t.Fatal(err)
	}

	_, err := resolveExecutable("fzf", path)
	if err == nil || !strings.Contains(err.Error(), "group- or world-writable") {
		t.Fatalf("resolveExecutable() error = %v, want group-writable ancestor rejection", err)
	}
}

func TestApplicationRejectsReplaceableExecutableBeforeReadingSecrets(t *testing.T) {
	home := trustedTempDir(t)
	configDirectory := filepath.Join(home, configDirName)
	binDirectory := filepath.Join(home, "shared-bin")
	for _, directory := range []string{configDirectory, binDirectory} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	tshPath := filepath.Join(binDirectory, "tsh")
	if err := writeTestExecutable(tshPath, "#!/bin/sh\nexit 90\n"); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binDirectory, 0o775); err != nil { // #nosec G302 -- intentionally insecure fixture.
		t.Fatal(err)
	}
	fzfPath := filepath.Join(home, "fzf")
	if err := writeTestExecutable(fzfPath, "#!/bin/sh\nprintf '1\\tfixture\\n'\n"); err != nil {
		t.Fatal(err)
	}
	configYAML := fmt.Sprintf(
		"keepass_db: unused.kdbx\ntsh_path: %q\nfzf_path: %q\nteleports:\n"+
			"  - name: fixture\n    proxy: fixture.invalid\n    keepass_entry: production\n",
		tshPath,
		fzfPath,
	)
	if err := os.WriteFile(filepath.Join(configDirectory, configFileName), []byte(configYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	app := application{
		output:      io.Discard,
		errorOutput: io.Discard,
		readKeePassPassword: func(context.Context, keepassPasswordSource, secretInput, io.Writer) ([]byte, error) {
			t.Fatal("requested secrets while the validated executable could still be replaced by another group member")
			return nil, nil
		},
	}
	if err := app.run(context.Background()); err == nil || !strings.Contains(err.Error(), "group- or world-writable") {
		t.Fatalf("run() error = %v, want rejection before requesting secrets", err)
	}
}

func TestResolveExecutableWithTrustedGroup(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name          string
		directoryMode os.FileMode
		fileMode      os.FileMode
		trustGroup    bool
		wantError     bool
	}{
		{name: "explicitly trusted group", directoryMode: 0o775, fileMode: 0o755, trustGroup: true},
		{name: "group membership is not implicit trust", directoryMode: 0o775, fileMode: 0o755, wantError: true},
		{name: "world write is never trusted", directoryMode: 0o777, fileMode: 0o755, trustGroup: true, wantError: true},
		{name: "file group write is still rejected", directoryMode: 0o775, fileMode: 0o775, trustGroup: true, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			directory := filepath.Join(trustedTempDir(t), "Cellar")
			binDirectory := filepath.Join(directory, "fzf", "version", "bin")
			if err := os.MkdirAll(binDirectory, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(binDirectory, "fzf")
			if err := writeTestExecutable(path, "#!/bin/sh\nexit 0\n"); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, test.fileMode); err != nil { // #nosec G302 -- tests writable-file rejection.
				t.Fatal(err)
			}
			if err := os.Chmod(directory, test.directoryMode); err != nil { // #nosec G302 -- tests directory trust boundaries.
				t.Fatal(err)
			}
			info, err := os.Stat(directory)
			if err != nil {
				t.Fatal(err)
			}
			groupID, err := fileGroupID(info)
			if err != nil {
				t.Fatal(err)
			}
			var trustedGroups []uint32
			if test.trustGroup {
				trustedGroups = []uint32{groupID}
			}
			resolved, err := resolveExecutable("fzf", path, trustedGroups...)
			if (err != nil) != test.wantError {
				t.Fatalf("resolveExecutable() error = %v, wantError = %v", err, test.wantError)
			}
			if err == nil && resolved != path {
				t.Errorf("resolved path = %q, want %q", resolved, path)
			}
		})
	}
}

func TestApplicationUsesConfiguredExecutableGroup(t *testing.T) {
	home := trustedTempDir(t)
	configDirectory := filepath.Join(home, configDirName)
	binDirectory := filepath.Join(home, "Cellar", "bin")
	for _, directory := range []string{configDirectory, binDirectory} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(binDirectory, 0o775); err != nil { // #nosec G302 -- models explicit trust of a Homebrew group.
		t.Fatal(err)
	}
	info, err := os.Stat(binDirectory)
	if err != nil {
		t.Fatal(err)
	}
	groupID, err := fileGroupID(info)
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(strconv.FormatUint(uint64(groupID), 10))
	if err != nil {
		t.Fatal(err)
	}
	fzfPath := filepath.Join(binDirectory, "fzf")
	tshPath := filepath.Join(binDirectory, "tsh")
	if err := writeTestExecutable(fzfPath, "#!/bin/sh\nprintf '1\\tfixture\\n'\n"); err != nil {
		t.Fatal(err)
	}
	if err := writeTestExecutable(tshPath, "#!/bin/sh\nexit 90\n"); err != nil {
		t.Fatal(err)
	}
	configYAML := fmt.Sprintf(
		"keepass_db: unused.kdbx\ntrusted_executable_groups: [%q]\ntsh_path: %q\nfzf_path: %q\nteleports:\n"+
			"  - name: fixture\n    proxy: fixture.invalid\n    keepass_entry: production\n",
		group.Name, tshPath, fzfPath,
	)
	if err := os.WriteFile(filepath.Join(configDirectory, configFileName), []byte(configYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	stopBeforeSecrets := errors.New("stop after validating both executables")
	app := application{
		output:      io.Discard,
		errorOutput: io.Discard,
		readKeePassPassword: func(context.Context, keepassPasswordSource, secretInput, io.Writer) ([]byte, error) {
			return nil, stopBeforeSecrets
		},
	}
	if err := app.run(context.Background()); !errors.Is(err, stopBeforeSecrets) {
		t.Fatalf("run() error = %v, want both executables accepted using the configured group", err)
	}
}

func TestPrepareLoginJobRejectsDuplicateKeePassEntries(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		passwords []string
	}{
		{name: "original order", passwords: []string{"dummy-secret-for-cluster-a", "dummy-secret-for-cluster-b"}},
		{name: "reversed order", passwords: []string{"dummy-secret-for-cluster-b", "dummy-secret-for-cluster-a"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			entries := []gokeepasslib.Entry{keepassEntry(test.passwords[0]), keepassEntry(test.passwords[1])}
			path := filepath.Join(t.TempDir(), "duplicates.kdbx")
			writeTestKeePassDatabase(t, path, "dummy-master", entries...)
			database, err := openKeePass(t.Context(), path, []byte("dummy-master"))
			if err != nil {
				t.Fatal(err)
			}
			job, err := (entryResolver{database: database}).prepareLoginJob(teleport{
				Name:         "cluster-b",
				Proxy:        "cluster-b.invalid",
				KeePassEntry: "production",
				TOTPSource:   totpSourcePrompt,
			})
			defer job.clear()
			if err == nil || !strings.Contains(err.Error(), "ambiguous KeePass entry") {
				t.Fatalf("prepareLoginJob() error = %v, want ambiguity error", err)
			}
			if len(job.password) != 0 || job.totp != nil {
				t.Fatal("prepared credentials from an ambiguous KeePass path")
			}
			for _, password := range test.passwords {
				if strings.Contains(err.Error(), password) {
					t.Fatal("ambiguity error exposes a password")
				}
			}
		})
	}
}

func TestTrustedExecutableOwner(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		ownerUID   uint32
		currentUID int
		want       bool
	}{
		{name: "root", ownerUID: 0, currentUID: 501, want: true},
		{name: "current user", ownerUID: 501, currentUID: 501, want: true},
		{name: "different user", ownerUID: 502, currentUID: 501, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := isTrustedExecutableOwner(test.ownerUID, test.currentUID); got != test.want {
				t.Errorf("isTrustedExecutableOwner(%d, %d) = %t, want %t", test.ownerUID, test.currentUID, got, test.want)
			}
		})
	}
}

func TestLoginJobsContinuesAfterPerLoginTimeout(t *testing.T) {
	t.Parallel()

	jobs := []loginJob{
		{name: "first", proxy: "first.example.com", password: []byte("one")},
		{name: "second", proxy: "second.example.com", password: []byte("two")},
	}
	var attempts []string
	var status bytes.Buffer
	runner := loginRunner{
		statusOutput: &status,
		login: func(_ context.Context, job *loginJob) error {
			attempts = append(attempts, job.name)
			if job.name == "first" {
				return context.DeadlineExceeded
			}
			return nil
		},
	}
	err := runner.loginJobs(context.Background(), jobs, true)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("loginJobs() error = %v, want deadline exceeded", err)
	}
	if got := strings.Join(attempts, ","); got != "first,second" {
		t.Errorf("attempts = %q, want both logins", got)
	}
	if got := status.String(); !strings.Contains(got, "first (first.example.com): failed") ||
		!strings.Contains(got, "second (second.example.com): ok") {
		t.Errorf("status = %q, want unambiguous statuses", got)
	}
	for i := range jobs {
		for _, value := range jobs[i].password {
			if value != 0 {
				t.Errorf("jobs[%d] password was not cleared", i)
				break
			}
		}
	}
}

func trustedTempDir(t *testing.T) string {
	t.Helper()

	homeDirectory, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("get user home directory: %v", err)
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	var createErrors []error
	for _, root := range []string{homeDirectory, workingDirectory} {
		directory, err := os.MkdirTemp(root, ".tshc-test-")
		if err != nil {
			createErrors = append(createErrors, fmt.Errorf("under %q: %w", root, err))
			continue
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(directory); err != nil {
				t.Errorf("remove trusted temporary directory: %v", err)
			}
		})
		return directory
	}
	t.Fatalf("create trusted temporary directory: %v", errors.Join(createErrors...))
	return ""
}

func TestApplicationStopsBeforeOpeningKeePassOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pass := []byte("fixture")
	a := application{output: io.Discard, errorOutput: io.Discard,
		readKeePassPassword: func(context.Context, keepassPasswordSource, secretInput, io.Writer) ([]byte, error) {
			cancel()
			return pass, nil
		}}
	err := a.login(ctx, config{KeePassDB: filepath.Join(t.TempDir(), "absent.kdbx")}, nil, true)
	if !errors.Is(err, context.Canceled) || !bytes.Equal(pass, make([]byte, len(pass))) {
		t.Fatalf("canceled while getting password: %v", err)
	}
}

func TestLoginJobsStopsBetweenClustersOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	var status bytes.Buffer
	jobs := []loginJob{{name: "a"}, {name: "b", password: []byte("discard")}}
	r := loginRunner{statusOutput: &status, login: func(context.Context, *loginJob) error {
		calls++
		cancel()
		return nil
	}}
	err := r.loginJobs(ctx, jobs, true)
	if !errors.Is(err, context.Canceled) || calls != 1 || strings.Contains(status.String(), "==> b") || !bytes.Equal(jobs[1].password, make([]byte, 7)) {
		t.Fatalf("calls=%d, err=%v, status=%q", calls, err, status.String())
	}
}

func TestResolveExecutableFollowsLinksBeforeParentComponents(t *testing.T) {
	dir := trustedTempDir(t)
	rel := filepath.Join(dir, "releases", "v16")
	bin := filepath.Join(rel, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{rel, dir} {
		if err := writeTestExecutable(filepath.Join(root, "tsh"), "#!/bin/sh\nexit 0\n"); err != nil {
			t.Fatal(err)
		}
	}
	raw := dir + "/current/../tsh"
	got, err := resolveExecutable("tsh", raw)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.Stat(raw)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := os.Stat(got)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(want, actual) {
		t.Fatal("resolved a different executable than the OS")
	}
}
