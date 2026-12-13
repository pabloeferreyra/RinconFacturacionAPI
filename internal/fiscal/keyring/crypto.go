package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
)

// DeriveKEK derives the 32-byte wrapping key with HKDF-SHA-256. The caller owns
// the returned buffer and must zero it after use.
func DeriveKEK(mk, salt, info []byte) ([]byte, error) {
	if len(mk) != KeySize {
		return nil, ErrInvalidKey
	}
	if len(salt) != SaltSize {
		return nil, ErrInvalidSalt
	}
	if len(info) == 0 {
		return nil, ErrInvalidContext
	}
	key, err := hkdf.Key(sha256.New, mk, salt, string(info), KeySize)
	if err != nil {
		return nil, ErrInvalidKey
	}
	return key, nil
}

// Seal encrypts with AES-256-GCM and appends the 16-byte tag.
func Seal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// Open authenticates and decrypts AES-256-GCM. The input is ciphertext || tag.
func Open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < TagSize {
		return nil, ErrInvalidCiphertext
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}

func newGCM(key, nonce []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	if len(nonce) != NonceSize {
		return nil, ErrInvalidNonce
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalidKey
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidKey
	}
	return aead, nil
}

// Zero overwrites a buffer. It is best-effort: Go does not promise secure
// erasure of copies made by the runtime or by other components.
func Zero(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
