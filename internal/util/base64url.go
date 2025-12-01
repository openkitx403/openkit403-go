package util

import (
	"encoding/base64"
	"strings"
)

// Base64URLEncode encodes data to base64url without padding
func Base64URLEncode(data []byte) string {
	encoded := base64.URLEncoding.EncodeToString(data)
	return strings.TrimRight(encoded, "=")
}

// Base64URLDecode decodes base64url encoded string
func Base64URLDecode(s string) ([]byte, error) {
	// Add padding if needed
	padding := (4 - len(s)%4) % 4
	s = s + strings.Repeat("=", padding)
	
	return base64.URLEncoding.DecodeString(s)
}