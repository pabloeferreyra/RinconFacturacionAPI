// Package pepper loads and validates the API key pepper versions mounted as
// secret files. It never logs or formats key material.
package pepper

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	// Prefix is the mandatory file name prefix for pepper versions.
	Prefix = "rfk_pepper_v"
	// keyLength is the pepper length in bytes.
	keyLength = 32
	// encodedLength is the hexadecimal length of a pepper.
	encodedLength = keyLength * 2
	// maxFileSize is the largest file the loader reads.
	maxFileSize = 4096
	// MinVersion is the lowest accepted version.
	MinVersion = 1
	// MaxVersion is the highest accepted version.
	MaxVersion = 32767
)

// Options configures a Load call. Dir and Required are mandatory.
type Options struct {
	Dir           string
	ActiveVersion uint16
	Required      RequiredVersions
}

// RequiredVersions reports the pepper versions used by active API keys.
type RequiredVersions interface {
	ActiveKeyVersions(ctx context.Context) ([]uint16, error)
}

// Set holds the loaded pepper versions in memory. The key material is private
// and is never part of a formatted representation.
type Set struct {
	active uint16
	keys   map[uint16][keyLength]byte
}

// Load reads every pepper file in Options.Dir, validates the material, ensures
// the active version is present, and checks the versions used by active API
// keys. It reads the directory only once and returns an immutable Set.
func Load(ctx context.Context, opts Options) (*Set, error) {
	if opts.Dir == "" {
		return nil, errors.New("pepper directory is required")
	}
	if opts.ActiveVersion < MinVersion || opts.ActiveVersion > MaxVersion {
		return nil, fmt.Errorf("pepper active version %d is out of range", opts.ActiveVersion)
	}
	if opts.Required == nil {
		return nil, errors.New("pepper required versions source is required")
	}
	entries, err := os.ReadDir(opts.Dir)
	if err != nil {
		return nil, errors.New("pepper directory cannot be read")
	}
	keys := make(map[uint16][keyLength]byte)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, Prefix) {
			continue
		}
		version, err := parseVersion(name)
		if err != nil {
			return nil, err
		}
		key, err := readKey(filepath.Join(opts.Dir, name), name)
		if err != nil {
			return nil, err
		}
		keys[version] = key
	}
	if _, ok := keys[opts.ActiveVersion]; !ok {
		return nil, fmt.Errorf("pepper active version %d is not available", opts.ActiveVersion)
	}
	required, err := opts.Required.ActiveKeyVersions(ctx)
	if err != nil {
		return nil, fmt.Errorf("pepper required versions: %w", err)
	}
	for _, version := range required {
		if version < MinVersion || version > MaxVersion {
			return nil, fmt.Errorf("pepper required version %d is out of range", version)
		}
		if _, ok := keys[version]; !ok {
			return nil, fmt.Errorf("pepper version %d required by active API keys is not available", version)
		}
	}
	return &Set{active: opts.ActiveVersion, keys: keys}, nil
}

// Key returns a copy of the pepper for version. The copy cannot modify the Set.
func (s *Set) Key(version uint16) ([keyLength]byte, bool) {
	if s == nil {
		return [keyLength]byte{}, false
	}
	key, ok := s.keys[version]
	return key, ok
}

// Versions returns the loaded versions in ascending order.
func (s *Set) Versions() []uint16 {
	if s == nil {
		return nil
	}
	versions := make([]uint16, 0, len(s.keys))
	for version := range s.keys {
		versions = append(versions, version)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	return versions
}

// ActiveVersion returns the version used to issue new API keys.
func (s *Set) ActiveVersion() uint16 {
	if s == nil {
		return 0
	}
	return s.active
}

// String returns a redacted representation. It never includes key material.
// It uses a value receiver so that both Set and *Set format redacted.
func (s Set) String() string {
	return fmt.Sprintf("pepper.Set(versions=%v active=%d)", s.Versions(), s.ActiveVersion())
}

// GoString returns a redacted representation for %#v. It uses a value receiver
// so that both Set and *Set format redacted.
func (s Set) GoString() string {
	return s.String()
}

func parseVersion(name string) (uint16, error) {
	invalid := fmt.Errorf("pepper file %s: invalid version suffix", name)
	suffix := strings.TrimPrefix(name, Prefix)
	if suffix == "" || len(suffix) > 5 {
		return 0, invalid
	}
	if len(suffix) > 1 && suffix[0] == '0' {
		return 0, invalid
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, invalid
		}
	}
	n, err := strconv.Atoi(suffix)
	if err != nil || n < MinVersion || n > MaxVersion {
		return 0, invalid
	}
	return uint16(n), nil
}

func readKey(path, name string) ([keyLength]byte, error) {
	var key [keyLength]byte
	info, err := os.Stat(path)
	if err != nil {
		return key, fmt.Errorf("pepper file %s: cannot stat file", name)
	}
	if !info.Mode().IsRegular() {
		return key, fmt.Errorf("pepper file %s: entry is not a regular file", name)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return key, fmt.Errorf("pepper file %s: permissions are too broad", name)
	}
	if info.Size() > maxFileSize {
		return key, fmt.Errorf("pepper file %s: file is too large", name)
	}
	file, err := os.Open(path)
	if err != nil {
		return key, fmt.Errorf("pepper file %s: cannot read file", name)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil {
		return key, fmt.Errorf("pepper file %s: cannot read file", name)
	}
	defer clear(data)
	if len(data) > maxFileSize {
		return key, fmt.Errorf("pepper file %s: file is too large", name)
	}
	return decodeKey(name, string(data))
}

func decodeKey(name, raw string) ([keyLength]byte, error) {
	var key [keyLength]byte
	value := raw
	switch {
	case strings.HasSuffix(value, "\r\n"):
		value = value[:len(value)-2]
	case strings.HasSuffix(value, "\n"):
		value = value[:len(value)-1]
	}
	if len(value) != encodedLength {
		return key, fmt.Errorf("pepper file %s: invalid length", name)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return key, fmt.Errorf("pepper file %s: invalid content", name)
		}
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return key, fmt.Errorf("pepper file %s: invalid content", name)
	}
	defer clear(decoded)
	copy(key[:], decoded)
	return key, nil
}
