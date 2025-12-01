package util

import (
	"crypto/rand"
)

// GenerateNonce generates a cryptographically random nonce
func GenerateNonce() (string, error) {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return Base64URLEncode(b), nil
}