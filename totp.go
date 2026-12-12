package main

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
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

func (j *loginJob) readTOTP(ctx context.Context, input secretInput, output io.Writer) ([]byte, error) {
	if j.totpSource == totpSourceKeePass {
		if j.totp == nil {
			return nil, errors.New("KeePass TOTP settings are missing")
		}
		code, err := j.totp.generate(time.Now())
		if err != nil {
			return nil, err
		}
		return []byte(code), nil
	}

	if _, err := fmt.Fprintf(output, "TOTP for %s (%s): ", j.name, j.proxy); err != nil {
		return nil, fmt.Errorf("write TOTP prompt: %w", err)
	}
	code, err := input.ReadSecret(ctx)
	if _, newlineErr := fmt.Fprintln(output); newlineErr != nil {
		clear(code)
		return nil, errors.Join(err, fmt.Errorf("finish TOTP prompt: %w", newlineErr))
	}
	if err != nil {
		clear(code)
		return nil, fmt.Errorf("read TOTP: %w", err)
	}
	if len(code) != 6 && len(code) != 8 {
		clear(code)
		return nil, errors.New("TOTP must contain 6 or 8 digits")
	}
	for _, character := range code {
		if character < '0' || character > '9' {
			clear(code)
			return nil, errors.New("TOTP must contain digits only")
		}
	}
	return code, nil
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
