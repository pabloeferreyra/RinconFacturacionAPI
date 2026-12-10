package auth

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
)

const (
	tokenPrefix  = "rfk_"
	idLength     = 32
	secretLength = 43
	tokenLength  = len(tokenPrefix) + idLength + 1 + secretLength
)

var errInvalidToken = errors.New("invalid API key token")

type parsedToken struct {
	keyID  string
	secret [32]byte
}

func parseToken(token string) (parsedToken, error) {
	var parsed parsedToken
	if len(token) != tokenLength || token[:len(tokenPrefix)] != tokenPrefix || token[len(tokenPrefix)+idLength] != '_' {
		return parsed, errInvalidToken
	}
	id := token[len(tokenPrefix) : len(tokenPrefix)+idLength]
	for i := 0; i < len(id); i++ {
		if !((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f')) {
			return parsed, errInvalidToken
		}
	}
	decodedID, err := hex.DecodeString(id)
	if err != nil || len(decodedID) != 16 {
		return parsed, errInvalidToken
	}
	secretText := token[len(tokenPrefix)+idLength+1:]
	secret, err := base64.RawURLEncoding.Strict().DecodeString(secretText)
	if err != nil || len(secret) != len(parsed.secret) || base64.RawURLEncoding.EncodeToString(secret) != secretText {
		clear(secret)
		return parsed, errInvalidToken
	}
	parsed.keyID = id
	copy(parsed.secret[:], secret)
	clear(secret)
	return parsed, nil
}
