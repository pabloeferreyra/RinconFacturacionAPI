package keyring

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestDeriveKEKVector(t *testing.T) {
	mk := bytes.Repeat([]byte{0x01}, KeySize)
	salt := bytes.Repeat([]byte{0x02}, SaltSize)
	info, _ := KEKContext("prod", 1)
	got, err := DeriveKEK(mk, salt, info)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("d8158c974ff9807ee102a79f47a33e9c5d8d256de8c0b9a2f3374ab96c8b03d2")
	if !bytes.Equal(got, want) {
		t.Fatalf("KEK = %x, want %x", got, want)
	}
}

func TestDeriveKEKRejectsInvalidInput(t *testing.T) {
	mk := make([]byte, KeySize)
	salt := make([]byte, SaltSize)
	info, _ := KEKContext("prod", 1)
	if _, err := DeriveKEK(mk[:31], salt, info); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short MK: %v", err)
	}
	if _, err := DeriveKEK(mk, salt[:31], info); !errors.Is(err, ErrInvalidSalt) {
		t.Fatalf("short salt: %v", err)
	}
	if _, err := DeriveKEK(mk, salt, nil); !errors.Is(err, ErrInvalidContext) {
		t.Fatalf("empty info: %v", err)
	}
}

func TestSealOpen(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, KeySize)
	nonce := bytes.Repeat([]byte{0x22}, NonceSize)
	aad := []byte("aad")
	plaintext := []byte("credential envelope")
	ciphertext, err := Seal(key, nonce, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != len(plaintext)+TagSize {
		t.Fatalf("ciphertext length = %d", len(ciphertext))
	}
	opened, err := Open(key, nonce, ciphertext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("plaintext mismatch")
	}
	if _, err := Open(key, nonce, ciphertext, []byte("other")); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong AAD: %v", err)
	}
	tampered := append([]byte(nil), ciphertext...)
	tampered[0] ^= 1
	if _, err := Open(key, nonce, tampered, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered ciphertext: %v", err)
	}
	tampered = append([]byte(nil), ciphertext...)
	tampered[len(tampered)-1] ^= 1
	if _, err := Open(key, nonce, tampered, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered tag: %v", err)
	}
	if _, err := Open(key, bytes.Repeat([]byte{0x23}, NonceSize), ciphertext, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong nonce: %v", err)
	}
	if _, err := Open([]byte("short"), nonce, ciphertext, aad); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key: %v", err)
	}
	if _, err := Open(key, nonce[:11], ciphertext, aad); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("short nonce: %v", err)
	}
	if _, err := Open(key, nonce, ciphertext[:TagSize-1], aad); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("short ciphertext: %v", err)
	}
}

func TestZero(t *testing.T) {
	data := []byte{1, 2, 3}
	Zero(data)
	if !bytes.Equal(data, []byte{0, 0, 0}) {
		t.Fatalf("data = %v", data)
	}
}
