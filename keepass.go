package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/tobischo/gokeepasslib/v3"
)

type totpSettings struct {
	secret    []byte
	period    uint
	digits    otp.Digits
	algorithm otp.Algorithm
	encoder   otp.Encoder
}

func (s *totpSettings) clear() {
	clear(s.secret)
}

func (s totpSettings) generate(at time.Time) (string, error) {
	code, err := totp.GenerateCodeCustom(string(s.secret), at, totp.ValidateOpts{
		Period:    s.period,
		Skew:      0,
		Digits:    s.digits,
		Algorithm: s.algorithm,
		Encoder:   s.encoder,
	})
	if err != nil {
		return "", fmt.Errorf("generate TOTP: %w", err)
	}
	return code, nil
}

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

// openKeePass returns a database with protected entries unlocked for copying.
// Callers must relock the entries after preparing login jobs.
func openKeePass(ctx context.Context, path string, password []byte) (*gokeepasslib.Database, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	database := gokeepasslib.NewDatabase()
	// DBCredentials expects the SHA-256 hash, as produced by
	// NewPasswordCredentials. Hash bytes directly to avoid a master-password string.
	passwordHash := sha256.Sum256(password)
	database.Credentials = &gokeepasslib.DBCredentials{Passphrase: passwordHash[:]}
	defer clearDatabaseCredentials(database)
	defer func() {
		if database.Content != nil {
			// Parsed entries own their data; discard the duplicate decrypted payload.
			clear(database.Content.RawData)
			database.Content.RawData = nil
		}
	}()

	file, err := openRegularFile(path)
	if err != nil {
		return nil, fmt.Errorf("open KeePass database %q: %w", path, err)
	}
	// Decode is synchronous. Close the file before exposing unlocked entries.
	decodeErr := gokeepasslib.NewDecoder(file).Decode(database)
	if err := errors.Join(decodeErr, file.Close()); err != nil {
		return nil, fmt.Errorf("read KeePass database %q: %w", path, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := unlockEntries(database); err != nil {
		return nil, err
	}
	return database, nil
}

func unlockEntries(database *gokeepasslib.Database) error {
	// The decoder permits missing XML elements. UnlockProtectedEntries assumes Root exists.
	if database.Content == nil || database.Content.Root == nil || len(database.Content.Root.Groups) == 0 {
		return errors.New("KeePass database has no root group")
	}
	if err := database.UnlockProtectedEntries(); err != nil {
		return fmt.Errorf("unlock protected KeePass entries: %w", err)
	}
	return nil
}

func clearDatabaseCredentials(database *gokeepasslib.Database) {
	if database == nil || database.Credentials == nil {
		return
	}
	clear(database.Credentials.Passphrase)
	clear(database.Credentials.Key)
	clear(database.Credentials.Windows)
	database.Credentials = nil
}

type entryResolver struct {
	database *gokeepasslib.Database
	groups   map[string]*groupLookup
	children map[*gokeepasslib.Group]map[string]*gokeepasslib.Group
}

type groupLookup struct {
	titles  map[string]entryMatch
	scanned bool
}

type entryMatch struct {
	entry     *gokeepasslib.Entry
	ambiguous bool
}

func (g *groupLookup) match(entries []gokeepasslib.Entry, title string) entryMatch {
	if !g.scanned {
		// Retain only requested titles, even for very large KeePass groups.
		for i := range entries {
			e := &entries[i]
			key := e.GetTitle()
			if prior, wanted := g.titles[key]; wanted {
				g.titles[key] = entryMatch{entry: e, ambiguous: prior.entry != nil}
			}
		}
		g.scanned = true
	}
	return g.titles[title]
}

// For small selections a linear scan costs less than hashing every title.
const minGroupRequests = 8
const minIndexedChildren = 128

func newEntryResolver(database *gokeepasslib.Database, teleports []teleport) entryResolver {
	r := entryResolver{database: database}
	if len(teleports) < minGroupRequests {
		return r
	}
	requests := make(map[string]int)
	for _, tp := range teleports {
		dir, _ := splitEntryPath(strings.Trim(tp.KeePassEntry, "/"))
		requests[dir]++
	}
	r.groups = make(map[string]*groupLookup)
	r.children = make(map[*gokeepasslib.Group]map[string]*gokeepasslib.Group)
	for _, tp := range teleports {
		dir, title := splitEntryPath(strings.Trim(tp.KeePassEntry, "/"))
		if requests[dir] < minGroupRequests {
			continue
		}
		group := r.groups[dir]
		if group == nil {
			group = &groupLookup{titles: make(map[string]entryMatch, requests[dir])}
			r.groups[dir] = group
		}
		group.titles[title] = entryMatch{}
	}
	return r
}

func splitEntryPath(path string) (dir, title string) {
	dir, title, found := strings.CutLast(path, "/")
	if !found {
		return "", path
	}
	return dir, title
}

// childGroup returns the group and whether its name is ambiguous.
// Keep short or single lookups linear. Index wide parents once per batch.
func (r entryResolver) childGroup(parent *gokeepasslib.Group, name string) (*gokeepasslib.Group, bool) {
	if r.children == nil || len(parent.Groups) < minIndexedChildren {
		var match *gokeepasslib.Group
		for i := range parent.Groups {
			if parent.Groups[i].Name != name {
				continue
			}
			if match != nil {
				return nil, true
			}
			match = &parent.Groups[i]
		}
		return match, false
	}

	index := r.children[parent]
	if index == nil {
		index = make(map[string]*gokeepasslib.Group, len(parent.Groups))
		for i := range parent.Groups {
			child := &parent.Groups[i]
			if _, exists := index[child.Name]; exists {
				index[child.Name] = nil
			} else {
				index[child.Name] = child
			}
		}
		r.children[parent] = index
	}
	child, present := index[name]
	return child, present && child == nil
}

func (r entryResolver) findEntry(path string) (*gokeepasslib.Entry, error) {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil, errors.New("KeePass entry path must not be empty")
	}
	database := r.database
	if database == nil || database.Content == nil || database.Content.Root == nil || len(database.Content.Root.Groups) == 0 {
		return nil, errors.New("KeePass database has no root group")
	}

	if strings.Contains(path, "//") {
		return nil, fmt.Errorf("KeePass entry path %q contains an empty component", path)
	}
	group := &database.Content.Root.Groups[0]
	dir, title := splitEntryPath(path)
	for remaining := dir; remaining != ""; {
		var name string
		name, remaining, _ = strings.Cut(remaining, "/")
		next, ambiguous := r.childGroup(group, name)
		if ambiguous {
			return nil, fmt.Errorf("ambiguous KeePass group %q while resolving %q", name, path)
		}
		if next == nil {
			return nil, fmt.Errorf("KeePass group %q not found while resolving %q", name, path)
		}
		group = next
	}

	var match entryMatch
	if lookup := r.groups[dir]; lookup != nil {
		match = lookup.match(group.Entries, title)
	} else {
		for i := range group.Entries {
			e := &group.Entries[i]
			if e.GetTitle() == title {
				if match.entry != nil {
					match.ambiguous = true
					break
				}
				match.entry = e
			}
		}
	}
	if match.ambiguous {
		return nil, fmt.Errorf("ambiguous KeePass entry %q", path)
	}
	if match.entry != nil {
		return match.entry, nil
	}
	return nil, fmt.Errorf("KeePass entry %q not found", path)
}

func parseTOTPSettings(raw string) (totpSettings, error) {
	if raw == "" {
		return totpSettings{}, errors.New("TOTP URI not found in KeePass entry field otp")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return totpSettings{}, errors.New("TOTP URI is malformed")
	}
	if parsed.Scheme != "otpauth" || parsed.Host != "totp" {
		return totpSettings{}, errors.New("TOTP URI must use otpauth://totp")
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return totpSettings{}, errors.New("TOTP URI contains invalid parameters")
	}
	for _, name := range []string{"secret", "algorithm", "digits", "period", "encoder"} {
		if len(query[name]) > 1 {
			return totpSettings{}, errors.New("TOTP URI contains repeated parameters")
		}
	}
	algorithm := otp.AlgorithmSHA1
	if values, present := query["algorithm"]; present {
		switch strings.ToUpper(values[0]) {
		case "SHA1":
		case "SHA256":
			algorithm = otp.AlgorithmSHA256
		case "SHA512":
			algorithm = otp.AlgorithmSHA512
		default:
			return totpSettings{}, errors.New("TOTP algorithm must be SHA1, SHA256, or SHA512")
		}
	}
	digits := otp.DigitsSix
	if values, present := query["digits"]; present {
		switch values[0] {
		case "6":
		case "8":
			digits = otp.DigitsEight
		default:
			return totpSettings{}, errors.New("TOTP digits must be 6 or 8")
		}
	}
	period := uint64(30)
	if values, present := query["period"]; present {
		period, err = strconv.ParseUint(values[0], 10, 64)
		if err != nil || period == 0 || period > 300 {
			return totpSettings{}, errors.New("TOTP period must be between 1 and 300 seconds")
		}
	}
	if query.Get("encoder") != "" {
		return totpSettings{}, errors.New("TOTP URI must use the standard numeric encoder")
	}
	secret := strings.ToUpper(strings.TrimSpace(query.Get("secret")))
	if secret == "" {
		return totpSettings{}, errors.New("TOTP URI has no secret")
	}
	if remainder := len(secret) % 8; remainder != 0 {
		secret += strings.Repeat("=", 8-remainder)
	}
	decoded, decodeErr := base32.StdEncoding.DecodeString(secret)
	clear(decoded)
	if decodeErr != nil || len(decoded) == 0 {
		return totpSettings{}, errors.New("TOTP secret must contain valid Base32 data")
	}
	return totpSettings{
		secret:    []byte(secret),
		period:    uint(period),
		digits:    digits,
		algorithm: algorithm,
	}, nil
}
