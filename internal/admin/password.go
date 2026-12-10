package admin

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemoryKiB = 65536
	argonTime      = 3
	argonThreads   = 2
	argonSaltLen   = 16
	argonKeyLen    = 32
)

var dummyPasswordHash string

func init() {
	hash, err := HashPassword("not-a-real-password")
	if err == nil {
		dummyPasswordHash = hash
	}
}

type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemoryKiB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

func VerifyPassword(password, encoded string) (bool, error) {
	params, err := parseArgonHash(encoded)
	if err != nil {
		return false, err
	}
	key := argon2.IDKey([]byte(password), params.salt, params.time, params.memory, params.threads, uint32(len(params.key)))
	if len(key) != len(params.key) {
		return false, nil
	}
	var diff byte
	for i := range key {
		diff |= key[i] ^ params.key[i]
	}
	return diff == 0, nil
}

func NeedsRehash(encoded string) bool {
	params, err := parseArgonHash(encoded)
	if err != nil {
		return true
	}
	if params.memory < argonMemoryKiB || params.time < argonTime || params.threads < argonThreads || len(params.key) < argonKeyLen {
		return true
	}
	return false
}

func parseArgonHash(encoded string) (argonParams, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return argonParams{}, errors.New("invalid argon2 hash")
	}
	if parts[2] != "v=19" {
		return argonParams{}, errors.New("unsupported argon2 version")
	}
	var memory uint32
	var timeCost uint32
	var threads uint8
	for _, field := range strings.Split(parts[3], ",") {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			return argonParams{}, errors.New("invalid argon2 parameters")
		}
		switch key {
		case "m":
			parsed, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return argonParams{}, err
			}
			memory = uint32(parsed)
		case "t":
			parsed, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return argonParams{}, err
			}
			timeCost = uint32(parsed)
		case "p":
			parsed, err := strconv.ParseUint(value, 10, 8)
			if err != nil {
				return argonParams{}, err
			}
			threads = uint8(parsed)
		default:
			return argonParams{}, errors.New("unknown argon2 parameter")
		}
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return argonParams{}, err
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return argonParams{}, err
	}
	if memory == 0 || timeCost == 0 || threads == 0 || len(salt) == 0 || len(key) == 0 {
		return argonParams{}, errors.New("invalid argon2 parameters")
	}
	return argonParams{memory: memory, time: timeCost, threads: threads, salt: salt, key: key}, nil
}
