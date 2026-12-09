package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ResolvePEM loads a PEM payload from either an environment variable (raw PEM, \n-escaped PEM, or base64 PEM)
// or a bounded regular file, enforcing mutual exclusion and failing closed without echoing secret material.
func ResolvePEM(envName, filePath string, maxBytes int64) ([]byte, error) {
	switch {
	case envName != "" && filePath != "":
		return nil, errors.New("config: PEM source cannot set both *_env and *_file")
	case envName != "":
		raw := os.Getenv(envName)
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("config: PEM env %q is unset or empty", envName)
		}
		data, err := DecodePEMValue(raw, maxBytes)
		if err != nil {
			return nil, fmt.Errorf("config: PEM env %q: %w", envName, err)
		}
		return data, nil
	case filePath != "":
		return ReadBoundedRegularFile(filePath, maxBytes)
	default:
		return nil, errors.New("config: PEM source requires *_env or *_file")
	}
}

// DecodePEMValue decodes raw multiline PEM, literal \n-escaped PEM, or standard base64-encoded PEM
// bounded by maxBytes. Error messages never echo secret bytes.
func DecodePEMValue(raw string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("PEM value is empty")
	}
	if int64(len(trimmed)) > maxBytes*2 {
		return nil, fmt.Errorf("PEM value exceeds %d-byte limit", maxBytes)
	}
	if strings.Contains(trimmed, "-----BEGIN ") {
		if !strings.Contains(trimmed, "\n") && strings.Contains(trimmed, `\n`) {
			trimmed = strings.ReplaceAll(trimmed, `\r\n`, "\n")
			trimmed = strings.ReplaceAll(trimmed, `\n`, "\n")
		}
		if int64(len(trimmed)) > maxBytes {
			return nil, fmt.Errorf("PEM value exceeds %d-byte limit", maxBytes)
		}
		return []byte(trimmed), nil
	}
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, trimmed)
	decoded, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, errors.New("invalid PEM or base64-encoded PEM value")
	}
	if int64(len(decoded)) > maxBytes {
		return nil, fmt.Errorf("decoded PEM exceeds %d-byte limit", maxBytes)
	}
	if !bytes.Contains(decoded, []byte("-----BEGIN ")) {
		return nil, errors.New("decoded value is not valid PEM")
	}
	return decoded, nil
}
