// Package mklifecycle handles operator-driven generation and activation of
// Master Keys. It never exposes MK material through logs, errors or arguments.
package mklifecycle

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/keyring"
)

var (
	ErrInvalidDestination  = errors.New("invalid MK destination")
	ErrDestinationExists   = errors.New("MK destination already exists")
	ErrRandomSourceFailure = errors.New("cannot generate MK material")
)

// GenerateFile creates a new MK file with 256 cryptographically random bits,
// encoded as 64 lowercase hexadecimal characters. The destination must be an
// explicitly selected path outside /run/secrets. Existing files are never
// overwritten and the file is created with mode 0600.
func GenerateFile(path string) error {
	return generateFile(path, rand.Reader)
}

func generateFile(path string, random io.Reader) error {
	if random == nil {
		return fmt.Errorf("%w: random source is missing", ErrRandomSourceFailure)
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("%w: path is required", ErrInvalidDestination)
	}
	clean := filepath.Clean(trimmed)
	if isRunSecretsPath(clean) {
		return fmt.Errorf("%w: /run/secrets is reserved for Docker Swarm Secrets", ErrInvalidDestination)
	}
	absolute, err := filepath.Abs(clean)
	if err != nil {
		return fmt.Errorf("%w: cannot resolve destination directory", ErrInvalidDestination)
	}
	if isRunSecretsPath(absolute) {
		return fmt.Errorf("%w: /run/secrets is reserved for Docker Swarm Secrets", ErrInvalidDestination)
	}

	if info, err := os.Stat(absolute); err == nil {
		if info.IsDir() {
			return fmt.Errorf("%w: destination is a directory", ErrInvalidDestination)
		}
		return fmt.Errorf("%w: %s", ErrDestinationExists, absolute)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect MK destination: %w", err)
	}

	directory := filepath.Dir(absolute)
	directoryInfo, err := os.Stat(directory)
	if err != nil || !directoryInfo.IsDir() {
		return fmt.Errorf("%w: destination directory does not exist", ErrInvalidDestination)
	}
	if runtime.GOOS != "windows" && directoryInfo.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("%w: destination directory is world-writable", ErrInvalidDestination)
	}

	key := make([]byte, keyring.KeySize)
	defer keyring.Zero(key)
	if _, err := io.ReadFull(random, key); err != nil {
		return fmt.Errorf("%w: %v", ErrRandomSourceFailure, err)
	}
	allZero := true
	for _, b := range key {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return fmt.Errorf("%w: random output is invalid", ErrRandomSourceFailure)
	}
	encoded := make([]byte, hex.EncodedLen(len(key)))
	hex.Encode(encoded, key)

	file, err := os.OpenFile(absolute, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", ErrDestinationExists, absolute)
		}
		return fmt.Errorf("create MK file: %w", err)
	}
	closed := false
	success := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
		if !success {
			_ = os.Remove(absolute)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		return fmt.Errorf("set MK file permissions: %w", err)
	}
	if _, err := file.Write(encoded); err != nil {
		return fmt.Errorf("write MK file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync MK file: %w", err)
	}
	if err := file.Close(); err != nil {
		closed = true
		return fmt.Errorf("close MK file: %w", err)
	}
	closed = true
	success = true
	return nil
}

func isRunSecretsPath(path string) bool {
	normalized := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	return normalized == "/run/secrets" || strings.HasPrefix(normalized, "/run/secrets/")
}
