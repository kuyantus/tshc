package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
)

// Validate the selected executables before opening KeePass. Never substitute
// the default client for an invalid explicit override.
func resolveLoginClients(ctx context.Context, teleports []teleport, defaultPath string, trustedGroupIDs []uint32) ([]teleport, error) {
	type result struct {
		path string
		err  error
	}
	paths := make(map[string]result)
	selected := make([]teleport, 0, len(teleports))
	var errs []error
	for _, tp := range teleports {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			return nil, errors.Join(errs...)
		}
		configured := tp.TSHPath
		if configured == "" {
			configured = defaultPath
		}
		client, ok := paths[configured]
		if !ok {
			client.path, client.err = resolveExecutable("tsh", configured, trustedGroupIDs...)
			paths[configured] = client
		}
		if client.err != nil {
			errs = append(errs, fmt.Errorf("select tsh for %s (%s): %w", tp.Name, tp.Proxy, client.err))
			continue
		}
		tp.TSHPath = client.path
		selected = append(selected, tp)
	}
	return selected, errors.Join(errs...)
}

func resolveExecutable(name, configuredPath string, trustedGroupIDs ...uint32) (string, error) {
	path := configuredPath
	if path == "" {
		var err error
		path, err = exec.LookPath(name)
		if err != nil {
			return "", fmt.Errorf("find %s in PATH: %w", name, err)
		}
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("configured %s path must be absolute", name)
	}
	// Resolve links before any lexical cleanup of ".." components.
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("inspect %s executable path: %w", name, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("inspect %s executable %q: %w", name, path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("%s path %q is not an executable regular file", name, path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("refusing insecure %s executable %q: file is group- or world-writable", name, path)
	}
	if err := validateExecutableOwner(name, path, "file", info); err != nil {
		return "", err
	}
	if err := validateExecutableParents(name, path, trustedGroupIDs); err != nil {
		return "", err
	}
	if _, err := exec.LookPath(path); err != nil {
		return "", fmt.Errorf("check %s execution access: %w", name, err)
	}
	return path, nil
}

func validateExecutableParents(name, path string, trustedGroupIDs []uint32) error {
	for directory := filepath.Dir(path); ; directory = filepath.Dir(directory) {
		info, err := os.Stat(directory)
		if err != nil {
			return fmt.Errorf("inspect parent directory for %s executable %q: %w", name, path, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("parent path %q for %s executable is not a directory", directory, name)
		}
		// Directory writers can replace a validated executable even when they
		// cannot write to the executable itself. Allow only configured groups or
		// macOS administrators managing local software installations.
		untrustedGroupWritable := info.Mode().Perm()&0o020 != 0
		if untrustedGroupWritable {
			groupID, err := fileGroupID(info)
			if err != nil {
				return fmt.Errorf("inspect group of parent directory %q: %w", directory, err)
			}
			untrustedGroupWritable = !slices.Contains(trustedGroupIDs, groupID) &&
				!isTrustedAdministratorGroup(groupID)
		}
		if info.Mode().Perm()&0o002 != 0 || untrustedGroupWritable {
			return fmt.Errorf(
				"refusing insecure %s executable %q: parent directory %q is group- or world-writable",
				name,
				path,
				directory,
			)
		}
		if err := validateExecutableOwner(name, path, "parent directory "+directory, info); err != nil {
			return err
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return nil
		}
	}
}

func validateExecutableOwner(name, path, subject string, info os.FileInfo) error {
	ownerUID, err := fileOwnerUID(info)
	if err != nil {
		return fmt.Errorf("inspect owner of %s for %s executable %q: %w", subject, name, path, err)
	}
	currentUID := effectiveUID()
	if !isTrustedExecutableOwner(ownerUID, currentUID) {
		return fmt.Errorf(
			"refusing insecure %s executable %q: %s is owned by UID %d, not root or current UID %d",
			name,
			path,
			subject,
			ownerUID,
			currentUID,
		)
	}
	return nil
}

func isTrustedExecutableOwner(ownerUID uint32, currentUID int) bool {
	return ownerUID == 0 || int64(ownerUID) == int64(currentUID)
}
