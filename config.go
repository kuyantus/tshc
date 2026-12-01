package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
)

const (
	configDirName       = ".tshc"
	configFileName      = "teleports.yaml"
	defaultLoginTimeout = 5 * time.Minute
)

type config struct {
	KeePassDB               string                `yaml:"keepass_db"`
	KeePassPassword         keepassPasswordConfig `yaml:"keepass_password,omitempty"`
	LoginTimeout            *configDuration       `yaml:"login_timeout,omitempty"`
	TSHPath                 string                `yaml:"tsh_path,omitempty"`
	FZFPath                 string                `yaml:"fzf_path,omitempty"`
	TrustedExecutableGroups []string              `yaml:"trusted_executable_groups,omitempty"`
	Teleports               []teleport            `yaml:"teleports"`
}

func (c config) trustedExecutableGroupIDs() ([]uint32, error) {
	ids := make([]uint32, 0, len(c.TrustedExecutableGroups))
	for _, name := range c.TrustedExecutableGroups {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, errors.New("trusted_executable_groups must not contain an empty group name")
		}
		group, err := user.LookupGroup(name)
		if err != nil {
			return nil, fmt.Errorf("resolve trusted_executable_groups entry %q: %w", name, err)
		}
		id, err := strconv.ParseUint(group.Gid, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("parse ID for trusted executable group %q: %w", name, err)
		}
		ids = append(ids, uint32(id))
	}
	return ids, nil
}

type keepassPasswordConfig struct {
	Source keepassPasswordSource `yaml:"source,omitempty"`
}

type keepassPasswordSource string

const (
	keepassPasswordSourceKeychain keepassPasswordSource = "keychain"
	keepassPasswordSourcePrompt   keepassPasswordSource = "prompt"
	legacyKeychainPasswordSource  keepassPasswordSource = "legacy_keychain"
)

type teleport struct {
	Name         string     `yaml:"name"`
	Proxy        string     `yaml:"proxy"`
	KeePassEntry string     `yaml:"keepass_entry,omitempty"`
	TOTPSource   totpSource `yaml:"totp_source,omitempty"`
	TSHPath      string     `yaml:"tsh_path,omitempty"`
	TSHArgs      []string   `yaml:"tsh_args,omitempty"`
}

type totpSource string

const (
	totpSourceKeePass totpSource = "keepass"
	totpSourcePrompt  totpSource = "prompt"
)

type configDuration time.Duration

func (d *configDuration) UnmarshalYAML(node *yaml.Node) error {
	var value string
	if err := node.Decode(&value); err != nil {
		return fmt.Errorf("duration must be a string: %w", err)
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", value, err)
	}
	*d = configDuration(duration)
	return nil
}

func (c config) loginTimeout() time.Duration {
	if c.LoginTimeout == nil {
		return defaultLoginTimeout
	}
	return time.Duration(*c.LoginTimeout)
}

func (c *config) validate() error {
	c.KeePassDB = strings.TrimSpace(c.KeePassDB)
	c.KeePassPassword.Source = keepassPasswordSource(strings.TrimSpace(string(c.KeePassPassword.Source)))
	c.TSHPath = strings.TrimSpace(c.TSHPath)
	c.FZFPath = strings.TrimSpace(c.FZFPath)
	if c.KeePassDB == "" {
		return errors.New("keepass_db must not be empty")
	}
	if c.KeePassPassword.Source == "" {
		c.KeePassPassword.Source = keepassPasswordSourceKeychain
	}
	// Configurations from earlier releases used legacy_keychain for the regular
	// login Keychain. Keep them working while exposing only the simpler
	// keychain/prompt model to new configurations.
	if c.KeePassPassword.Source == legacyKeychainPasswordSource {
		c.KeePassPassword.Source = keepassPasswordSourceKeychain
	}
	switch c.KeePassPassword.Source {
	case keepassPasswordSourceKeychain, keepassPasswordSourcePrompt:
	default:
		return fmt.Errorf(
			"keepass_password.source must be %q or %q",
			keepassPasswordSourceKeychain,
			keepassPasswordSourcePrompt,
		)
	}
	if c.loginTimeout() <= 0 {
		return errors.New("login_timeout must be greater than zero")
	}
	for name, path := range map[string]string{"tsh_path": c.TSHPath, "fzf_path": c.FZFPath} {
		if err := validateExecutablePath(name, path); err != nil {
			return err
		}
	}
	if len(c.Teleports) == 0 {
		return errors.New("teleports must contain at least one entry")
	}

	for i := range c.Teleports {
		tp := &c.Teleports[i]
		tp.Name = strings.TrimSpace(tp.Name)
		tp.Proxy = strings.TrimSpace(tp.Proxy)
		tp.KeePassEntry = strings.TrimSpace(tp.KeePassEntry)
		tp.TSHPath = strings.TrimSpace(tp.TSHPath)
		if err := validateExecutablePath("tsh_path", tp.TSHPath); err != nil {
			return fmt.Errorf("teleports[%d]: %w", i, err)
		}
		tp.TOTPSource = totpSource(strings.TrimSpace(string(tp.TOTPSource)))
		if tp.Name == "" {
			return fmt.Errorf("teleports[%d].name must not be empty", i)
		}
		if tp.Proxy == "" {
			return fmt.Errorf("teleports[%d].proxy must not be empty", i)
		}
		if containsControlCharacter(tp.Name) || containsControlCharacter(tp.Proxy) {
			return fmt.Errorf("teleports[%d] name and proxy must not contain control characters", i)
		}
		if tp.TOTPSource == "" {
			tp.TOTPSource = totpSourceKeePass
		}
		switch tp.TOTPSource {
		case totpSourceKeePass:
			if tp.KeePassEntry == "" {
				return fmt.Errorf("teleports[%d].keepass_entry is required for totp_source %q", i, tp.TOTPSource)
			}
		case totpSourcePrompt:
			if tp.KeePassEntry == "" {
				return fmt.Errorf("teleports[%d].keepass_entry is required for the Teleport username and password", i)
			}
		default:
			return fmt.Errorf("teleports[%d].totp_source must be %q or %q", i, totpSourceKeePass, totpSourcePrompt)
		}
		for j, arg := range tp.TSHArgs {
			if strings.ContainsAny(arg, "\x00\r\n") {
				return fmt.Errorf("teleports[%d].tsh_args[%d] contains a forbidden control character", i, j)
			}
		}
	}

	return nil
}

func validateExecutablePath(name, path string) error {
	if path != "" && !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute path", name)
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return fmt.Errorf("%s contains a forbidden control character", name)
	}
	return nil
}

func containsControlCharacter(value string) bool {
	return strings.ContainsFunc(value, unicode.IsControl)
}

func loadConfig(path string) (_ config, returnErr error) {
	file, err := openRegularNoFollow(path)
	if err != nil {
		return config{}, fmt.Errorf("open regular config %q without following symlinks: %w", path, err)
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	if err := file.Chmod(0o600); err != nil {
		return config{}, fmt.Errorf("set private permissions on config %q: %w", path, err)
	}

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)

	var cfg config
	if err := decoder.Decode(&cfg); err != nil {
		return config{}, fmt.Errorf("decode config %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return config{}, fmt.Errorf("decode config %q: multiple YAML documents are not allowed", path)
		}
		return config{}, fmt.Errorf("decode config %q: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return config{}, fmt.Errorf("validate config %q: %w", path, err)
	}
	return cfg, nil
}

func ensureConfig(home string, output io.Writer) (string, bool, error) {
	configDir := filepath.Join(home, configDirName)
	if err := ensurePrivateDir(configDir); err != nil {
		return "", false, err
	}

	configPath := filepath.Join(configDir, configFileName)
	file, err := openRegularNoFollow(configPath)
	if errors.Is(err, os.ErrNotExist) {
		created, installErr := installInitialConfig(configPath, defaultConfig)
		if installErr != nil {
			return "", false, fmt.Errorf("install initial config: %w", installErr)
		}
		if created {
			if _, err := fmt.Fprintln(output, "Created", configPath, "— edit it and run tshc again."); err != nil {
				return "", false, fmt.Errorf("report created config: %w", err)
			}
			return configPath, true, nil
		}
		// Another process published the config. Apply the usual file checks to it.
		file, err = openRegularNoFollow(configPath)
	}
	if err != nil {
		return "", false, fmt.Errorf("open regular config %q without following symlinks: %w", configPath, err)
	}
	if err := errors.Join(file.Chmod(0o600), file.Close()); err != nil {
		return "", false, fmt.Errorf("secure config %q: %w", configPath, err)
	}
	return configPath, false, nil
}

func ensurePrivateDir(path string) error {
	err := os.Mkdir(path, 0o700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create config directory %q: %w", path, err)
	}
	directory, err := openDirectoryNoFollow(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("create config directory %q: %w", path, err)
		}
		return fmt.Errorf("open config directory %q without following symlinks: %w", path, err)
	}
	chmodErr := directory.Chmod(0o700) // #nosec G302 -- directories need execute permission; 0700 is private.
	closeErr := directory.Close()
	if err := errors.Join(chmodErr, closeErr); err != nil {
		return fmt.Errorf("secure config directory %q: %w", path, err)
	}
	return nil
}

func installInitialConfig(destination string, data []byte) (_ bool, returnErr error) {
	file, err := os.CreateTemp(filepath.Dir(destination), ".teleports-*.tmp")
	if err != nil {
		return false, err
	}
	defer func() { returnErr = errors.Join(returnErr, os.Remove(file.Name())) }()
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return false, err
	}
	// Link publishes the completed file atomically and preserves any existing config.
	if err := os.Link(file.Name(), destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
