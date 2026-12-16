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

	directory := filepath.Dir(absolute)
	directoryInfo, err := os.Stat(directory)
	if err != nil || !directoryInfo.IsDir() {
		return fmt.Errorf("%w: destination directory does not exist", ErrInvalidDestination)
	}
	// Resolve the destination directory to its canonical path. This prevents
	// a symlinked directory from bypassing the /run/secrets restriction and
	// pins the write to the directory that was validated.
	resolvedDirectory, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return fmt.Errorf("%w: cannot resolve destination directory", ErrInvalidDestination)
	}
	directoryInfo, err = os.Stat(resolvedDirectory)
	if err != nil || !directoryInfo.IsDir() {
		return fmt.Errorf("%w: destination directory does not exist", ErrInvalidDestination)
	}
	canonical := filepath.Join(resolvedDirectory, filepath.Base(absolute))
	if isRunSecretsPath(canonical) {
		return fmt.Errorf("%w: /run/secrets is reserved for Docker Swarm Secrets", ErrInvalidDestination)
	}

	if info, err := os.Lstat(canonical); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: destination is a symbolic link", ErrDestinationExists)
		}
		if info.IsDir() {
			return fmt.Errorf("%w: destination is a directory", ErrInvalidDestination)
		}
		return fmt.Errorf("%w: %s", ErrDestinationExists, canonical)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect MK destination: %w", err)
	}

	if runtime.GOOS != "windows" && directoryInfo.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: destination directory is group- or world-writable", ErrInvalidDestination)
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
	defer keyring.Zero(encoded)
	hex.Encode(encoded, key)

	// O_EXCL never follows a final symlink and never overwrites an existing
	// file, even if another process creates the destination concurrently.
	file, err := os.OpenFile(canonical, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", ErrDestinationExists, canonical)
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
			_ = os.Remove(canonical)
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
