package keyring

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Config selects the Docker Swarm Secrets directory, the crypto environment
// and the MK versions available to one worker.
type Config struct {
	Directory   string
	Environment string
	Versions    []uint32
}

// Provider holds immutable copies of the loaded MK versions. One worker uses one
// crypto environment; a lease with another environment must fail.
type Provider struct {
	mu          sync.RWMutex
	environment string
	keys        map[uint32][KeySize]byte
	closed      bool
}

// SecretName returns the deterministic Docker Secret name for one MK version.
func SecretName(environment string, version uint32) string {
	return fmt.Sprintf("rf-mk-%s-v%d", environment, version)
}

// Load reads and validates every configured MK secret. It fails closed: a
// missing, duplicate, malformed or wrongly sized secret prevents startup.
func Load(config Config) (*Provider, error) {
	if strings.TrimSpace(config.Directory) == "" {
		return nil, fmt.Errorf("%w: directory", ErrInvalidConfig)
	}
	if err := ValidateEnvironment(config.Environment); err != nil {
		return nil, err
	}
	if len(config.Versions) == 0 {
		return nil, fmt.Errorf("%w: no versions", ErrInvalidConfig)
	}

	seen := make(map[uint32]struct{}, len(config.Versions))
	keys := make(map[uint32][KeySize]byte, len(config.Versions))
	loaded := false
	defer func() {
		if loaded {
			return
		}
		for version := range keys {
			key := keys[version]
			Zero(key[:])
			delete(keys, version)
		}
	}()
	for _, version := range config.Versions {
		if version < MinVersion {
			return nil, ErrInvalidVersion
		}
		if _, exists := seen[version]; exists {
			return nil, fmt.Errorf("%w: version %d", ErrSecretDuplicate, version)
		}
		seen[version] = struct{}{}
		key, err := readSecret(config.Directory, SecretName(config.Environment, version))
		if err != nil {
			return nil, err
		}
		keys[version] = key
	}

	loaded = true
	return &Provider{
		environment: config.Environment,
		keys:        keys,
	}, nil
}

func readSecret(directory, name string) ([KeySize]byte, error) {
	var key [KeySize]byte
	path := filepath.Join(directory, name)
	file, err := os.Open(path)
	if err != nil {
		return key, fmt.Errorf("%w: %s", ErrSecretMissing, name)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return key, fmt.Errorf("%w: %s", ErrSecretInvalid, name)
	}
	if info.Size() != 64 && info.Size() != 65 {
		return key, fmt.Errorf("%w: %s", ErrSecretLength, name)
	}
	data, err := io.ReadAll(io.LimitReader(file, 66))
	if err != nil {
		return key, fmt.Errorf("%w: %s", ErrSecretInvalid, name)
	}
	defer Zero(data)
	if len(data) == 65 {
		if data[64] != '\n' {
			return key, fmt.Errorf("%w: %s", ErrSecretInvalid, name)
		}
		data = data[:64]
	}
	if len(data) != 64 {
		return key, fmt.Errorf("%w: %s", ErrSecretLength, name)
	}
	for _, c := range data {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return key, fmt.Errorf("%w: %s", ErrSecretInvalid, name)
	}
	if _, err := hex.Decode(key[:], data); err != nil {
		return key, fmt.Errorf("%w: %s", ErrSecretInvalid, name)
	}
	allZero := true
	for _, b := range key {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return [KeySize]byte{}, fmt.Errorf("%w: %s", ErrSecretInvalid, name)
	}
	return key, nil
}

// Environment returns the single crypto environment served by this provider.
func (p *Provider) Environment() string {
	if p == nil {
		return ""
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.environment
}

// Versions returns the loaded MK versions in ascending order.
func (p *Provider) Versions() []uint32 {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	versions := make([]uint32, 0, len(p.keys))
	for version := range p.keys {
		versions = append(versions, version)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	return versions
}

// WithKey copies one MK into a temporary buffer, invokes fn and zeroes the
// temporary buffer. The caller never receives the provider's master copy.
func (p *Provider) WithKey(version uint32, fn func([]byte) error) error {
	if p == nil {
		return ErrClosed
	}
	if fn == nil {
		return ErrInvalidKey
	}
	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		return ErrClosed
	}
	master, ok := p.keys[version]
	p.mu.RUnlock()
	if !ok {
		return ErrMKNotFound
	}
	copyKey := append([]byte(nil), master[:]...)
	Zero(master[:])
	defer Zero(copyKey)
	return fn(copyKey)
}

// Close zeroes every loaded MK. It is safe to call more than once.
func (p *Provider) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	for version := range p.keys {
		key := p.keys[version]
		Zero(key[:])
		delete(p.keys, version)
	}
	p.closed = true
}
