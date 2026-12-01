package main

import (
	"bytes"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEnsureConfigInstallsBundledConfig(t *testing.T) {
	t.Parallel()

	home := t.TempDir()

	var output bytes.Buffer
	configPath, created, err := ensureConfig(home, &output)
	if err != nil {
		t.Fatalf("ensureConfig() error = %v", err)
	}
	if !created {
		t.Fatal("ensureConfig() did not report a new configuration")
	}
	wantPath := filepath.Join(home, configDirName, configFileName)
	if configPath != wantPath {
		t.Errorf("config path = %q, want %q", configPath, wantPath)
	}
	installed, err := os.ReadFile(configPath) // #nosec G304 -- configPath is under t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(installed, defaultConfig) {
		t.Errorf("installed config does not match embedded default")
	}
	if !strings.Contains(output.String(), configPath) {
		t.Errorf("output = %q, want copied config path", output.String())
	}

	directoryInfo, err := os.Stat(filepath.Dir(configPath))
	if err != nil {
		t.Fatal(err)
	}
	if got := directoryInfo.Mode().Perm(); got != 0o700 {
		t.Errorf("config directory permissions = %o, want 700", got)
	}
	fileInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := fileInfo.Mode().Perm(); got != 0o600 {
		t.Errorf("config permissions = %o, want 600", got)
	}
	installedConfig, err := loadConfig(configPath)
	if err != nil {
		t.Fatalf("load embedded config: %v", err)
	}
	if len(installedConfig.Teleports) == 0 {
		t.Fatal("embedded config has no Teleport entries")
	}

	output.Reset()
	secondPath, created, err := ensureConfig(home, &output)
	if err != nil {
		t.Fatalf("second ensureConfig() error = %v", err)
	}
	if created {
		t.Fatal("second ensureConfig() reported an existing configuration as new")
	}
	if secondPath != configPath {
		t.Errorf("second config path = %q, want %q", secondPath, configPath)
	}
	if output.Len() != 0 {
		t.Errorf("second ensureConfig() output = %q, want none", output.String())
	}
}

func TestTrustedExecutableGroupIDs(t *testing.T) {
	t.Parallel()

	group, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		groups    []string
		wantError bool
	}{
		{name: "no groups trusted by default"},
		{name: "explicit group name", groups: []string{" " + group.Name + " "}},
		{name: "unknown group", groups: []string{"tshc-test-nonexistent-group"}, wantError: true},
		{name: "empty group", groups: []string{" "}, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := config{TrustedExecutableGroups: test.groups}
			ids, err := cfg.trustedExecutableGroupIDs()
			if (err != nil) != test.wantError {
				t.Fatalf("trustedExecutableGroupIDs() error = %v, wantError = %v", err, test.wantError)
			}
			if err != nil {
				return
			}
			if len(ids) != len(test.groups) {
				t.Fatalf("trusted group IDs = %v, want %d groups", ids, len(test.groups))
			}
			if len(ids) == 1 && strconv.FormatUint(uint64(ids[0]), 10) != group.Gid {
				t.Errorf("trusted group ID = %d, want %s", ids[0], group.Gid)
			}
		})
	}
}

func TestConfigRejectsDisplayControls(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, value string
	}{
		{"escape", "cluster\x1b[2J"},
		{"NUL", "cluster\x00"},
		{"DEL", "cluster\x7f"},
		{"C1", "cluster\u009b2J"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			for _, field := range []string{"name", "proxy"} {
				cfg := config{KeePassDB: "/fixture.kdbx", Teleports: []teleport{{ // #nosec G101 -- synthetic config, no credentials.
					Name: "cluster", Proxy: "example.com", KeePassEntry: "entry",
				}}}
				if field == "name" {
					cfg.Teleports[0].Name = test.value
				} else {
					cfg.Teleports[0].Proxy = test.value
				}
				if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "control characters") {
					t.Errorf("validate(%s) error = %v, want terminal-control rejection", field, err)
				}
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		yaml               string
		wantSource         totpSource
		wantPasswordSource keepassPasswordSource
		wantTimeout        time.Duration
		wantError          string
	}{
		{
			name: "defaults to keepass TOTP",
			yaml: `keepass_db: /tmp/passwords.kdbx
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
`,
			wantSource:         totpSourceKeePass,
			wantPasswordSource: keepassPasswordSourceKeychain,
			wantTimeout:        defaultLoginTimeout,
		},
		{
			name: "manual TOTP and custom timeout",
			yaml: `keepass_db: /tmp/passwords.kdbx
keepass_password:
  source: prompt
login_timeout: 90s
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
    totp_source: prompt
`,
			wantSource:         totpSourcePrompt,
			wantPasswordSource: keepassPasswordSourcePrompt,
			wantTimeout:        90 * time.Second,
		},
		{
			name: "normalizes legacy Keychain source",
			yaml: `keepass_db: /tmp/passwords.kdbx
keepass_password:
  source: legacy_keychain
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
`,
			wantSource:         totpSourceKeePass,
			wantPasswordSource: keepassPasswordSourceKeychain,
			wantTimeout:        defaultLoginTimeout,
		},
		{
			name: "rejects invalid password source",
			yaml: `keepass_db: /tmp/passwords.kdbx
keepass_password:
  source: environment
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
`,
			wantError: "keepass_password.source must be",
		},
		{
			name: "rejects unknown field",
			yaml: `keepass_db: /tmp/passwords.kdbx
unknown: true
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
`,
			wantError: "field unknown not found",
		},
		{
			name: "rejects invalid TOTP source",
			yaml: `keepass_db: /tmp/passwords.kdbx
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
    totp_source: magic
`,
			wantError: "totp_source must be",
		},
		{
			name: "rejects explicit zero timeout",
			yaml: `keepass_db: /tmp/passwords.kdbx
login_timeout: 0s
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
`,
			wantError: "login_timeout must be greater than zero",
		},
		{
			name: "rejects relative executable path",
			yaml: `keepass_db: /tmp/passwords.kdbx
tsh_path: bin/tsh
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
`,
			wantError: "tsh_path must be an absolute path",
		},
		{
			name: "rejects relative cluster client path",
			yaml: `keepass_db: /tmp/passwords.kdbx
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
    tsh_path: bin/tsh
`,
			wantError: "teleports[0]: tsh_path must be an absolute path",
		},
		{
			name: "rejects multiple documents",
			yaml: `keepass_db: /tmp/passwords.kdbx
teleports:
  - name: production
    proxy: teleport.example.com
    keepass_entry: Teleport/production
---
keepass_db: /tmp/other.kdbx
`,
			wantError: "multiple YAML documents",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), configFileName)
			if err := os.WriteFile(path, []byte(test.yaml), 0o600); err != nil {
				t.Fatal(err)
			}

			cfg, err := loadConfig(path)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("loadConfig() error = %v, want substring %q", err, test.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("loadConfig() error = %v", err)
			}
			if got := cfg.Teleports[0].TOTPSource; got != test.wantSource {
				t.Errorf("TOTPSource = %q, want %q", got, test.wantSource)
			}
			if got := cfg.KeePassPassword.Source; got != test.wantPasswordSource {
				t.Errorf("KeePassPassword.Source = %q, want %q", got, test.wantPasswordSource)
			}
			if got := cfg.loginTimeout(); got != test.wantTimeout {
				t.Errorf("loginTimeout() = %v, want %v", got, test.wantTimeout)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o600 {
				t.Errorf("config permissions = %o, want 600", got)
			}
		})
	}
}

func TestEnsurePrivateDirRejectsSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	err := ensurePrivateDir(link)
	if err == nil || !strings.Contains(err.Error(), "without following symlinks") {
		t.Fatalf("ensurePrivateDir() error = %v, want symlink rejection", err)
	}
}

func TestInstallInitialConfig(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	destination := filepath.Join(directory, "destination.yaml")

	if created, err := installInitialConfig(destination, []byte("content")); !created || err != nil {
		t.Fatalf("initial install = %v, %v", created, err)
	}
	if created, err := installInitialConfig(destination, []byte("replacement")); created || err != nil {
		t.Fatalf("second install = %v, %v", created, err)
	}
	content, err := os.ReadFile(destination) // #nosec G304 -- destination is inside t.TempDir and created by the test.
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "content" {
		t.Fatalf("destination content = %q, want content", content)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("destination permissions = %o, want 600", got)
	}
}

func TestEnsureConfigConcurrentFirstRun(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	const workers = 24
	type result struct {
		created bool
		data    []byte
		err     error
	}
	start := make(chan struct{})
	results := make(chan result, workers)
	for range workers {
		go func() {
			<-start
			path, created, err := ensureConfig(home, io.Discard)
			var data []byte
			if err == nil {
				data, err = os.ReadFile(path) // #nosec G304 -- ensureConfig returns a path under the test home.
			}
			results <- result{created, data, err}
		}()
	}
	close(start)
	creators := 0
	for range workers {
		got := <-results
		if got.err != nil || !bytes.Equal(got.data, defaultConfig) {
			t.Errorf("incomplete config after concurrent startup (bytes=%d, err=%v)", len(got.data), got.err)
		}
		if got.created {
			creators++
		}
	}
	if creators != 1 {
		t.Errorf("got %d successful initial installs, want 1", creators)
	}
	entries, err := os.ReadDir(filepath.Join(home, configDirName))
	if err != nil || len(entries) != 1 || entries[0].Name() != configFileName {
		t.Errorf("config directory after startup = %v, %v", entries, err)
	}
}
