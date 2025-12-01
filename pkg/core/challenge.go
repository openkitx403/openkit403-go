package core

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/openkitx403/openkit403-go/internal/util"
)

// CreateChallenge generates a new OpenKitx403 challenge
func CreateChallenge(method, path string, config *Config, ext map[string]interface{}) (string, *Challenge, error) {
	if config == nil {
		return "", nil, fmt.Errorf("config is required")
	}

	ttl := config.TTLSeconds
	if ttl == 0 {
		ttl = 60
	}

	nonce, err := util.GenerateNonce()
	if err != nil {
		return "", nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	now := time.Now().UTC()
	exp := now.Add(time.Duration(ttl) * time.Second)

	if ext == nil {
		ext = make(map[string]interface{})
	}

	challenge := &Challenge{
		V:          1,
		Alg:        "ed25519-solana",
		Nonce:      nonce,
		Ts:         formatTimestamp(now),
		Aud:        config.Audience,
		Method:     method,
		Path:       path,
		UABind:     config.UABinding,
		OriginBind: config.OriginBinding,
		ServerID:   config.Issuer,
		Exp:        formatTimestamp(exp),
		Ext:        ext,
	}

	// Encode challenge
	challengeJSON, err := json.Marshal(challenge)
	if err != nil {
		return "", nil, fmt.Errorf("failed to marshal challenge: %w", err)
	}

	challengeEncoded := util.Base64URLEncode(challengeJSON)
	headerValue := fmt.Sprintf(`OpenKitx403 realm="%s", version="1", challenge="%s"`,
		config.Issuer, challengeEncoded)

	return headerValue, challenge, nil
}

// formatTimestamp formats time in ISO 8601 format without milliseconds
func formatTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}