package core

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/mr-tron/base58"
	"github.com/openkitx403/openkit403-go/internal/crypto"
	"github.com/openkitx403/openkit403-go/internal/util"
)

// ParseAuthorizationHeader parses an OpenKitx403 authorization header
func ParseAuthorizationHeader(header string) (*AuthorizationParams, error) {
	if !strings.HasPrefix(header, "OpenKitx403 ") {
		return nil, fmt.Errorf("invalid authorization header format")
	}

	params := make(map[string]string)
	re := regexp.MustCompile(`(\w+)="([^"]*)"`)
	matches := re.FindAllStringSubmatch(header, -1)

	for _, match := range matches {
		if len(match) == 3 {
			params[match[1]] = match[2]
		}
	}

	required := []string{"addr", "sig", "challenge", "ts", "nonce"}
	for _, key := range required {
		if _, ok := params[key]; !ok {
			return nil, fmt.Errorf("missing required parameter: %s", key)
		}
	}

	return &AuthorizationParams{
		Addr:      params["addr"],
		Sig:       params["sig"],
		Challenge: params["challenge"],
		Ts:        params["ts"],
		Nonce:     params["nonce"],
		Bind:      params["bind"],
	}, nil
}

// VerifyAuthorization verifies an OpenKitx403 authorization header
func VerifyAuthorization(authHeader, method, path string, config *Config, headers map[string]string) (*VerifyResult, error) {
	if config == nil {
		return nil, fmt.Errorf("config is required")
	}

	// Parse authorization header
	params, err := ParseAuthorizationHeader(authHeader)
	if err != nil {
		return &VerifyResult{OK: false, Error: "Invalid authorization header"}, nil
	}

	// Decode challenge
	challengeJSON, err := util.Base64URLDecode(params.Challenge)
	if err != nil {
		return &VerifyResult{OK: false, Error: "Invalid challenge format"}, nil
	}

	var challenge Challenge
	if err := json.Unmarshal(challengeJSON, &challenge); err != nil {
		return &VerifyResult{OK: false, Error: "Invalid challenge format"}, nil
	}

	// Check protocol version
	if challenge.V != 1 {
		return &VerifyResult{OK: false, Error: "Unsupported protocol version"}, nil
	}

	// Check algorithm
	if challenge.Alg != "ed25519-solana" {
		return &VerifyResult{OK: false, Error: "Unsupported algorithm"}, nil
	}

	// Check expiration
	expiry, err := time.Parse("2006-01-02T15:04:05Z", challenge.Exp)
	if err != nil {
		return &VerifyResult{OK: false, Error: "Invalid expiration format"}, nil
	}
	if time.Now().UTC().After(expiry) {
		return &VerifyResult{OK: false, Error: "Challenge expired"}, nil
	}

	// Check audience
	if challenge.Aud != config.Audience {
		return &VerifyResult{OK: false, Error: "Invalid audience"}, nil
	}

	// Check server ID
	if challenge.ServerID != config.Issuer {
		return &VerifyResult{OK: false, Error: "Invalid server ID"}, nil
	}

	// Check timestamp skew
	clientTs, err := time.Parse("2006-01-02T15:04:05Z", params.Ts)
	if err != nil {
		return &VerifyResult{OK: false, Error: "Invalid timestamp format"}, nil
	}

	skew := config.ClockSkewSeconds
	if skew == 0 {
		skew = 120
	}

	now := time.Now().UTC()
	diff := math.Abs(now.Sub(clientTs).Seconds())
	if diff > float64(skew) {
		return &VerifyResult{OK: false, Error: "Timestamp outside allowed skew"}, nil
	}

	// Check method/path binding
	if config.BindMethodPath && params.Bind != "" {
		parts := strings.SplitN(params.Bind, ":", 2)
		if len(parts) != 2 {
			return &VerifyResult{OK: false, Error: "Invalid bind parameter format"}, nil
		}

		bindMethod := parts[0]
		bindPath := parts[1]

		if bindMethod != method || bindPath != path {
			return &VerifyResult{OK: false, Error: "Bind parameter mismatch"}, nil
		}
	}

	// Check origin binding
	if challenge.OriginBind && headers != nil {
		origin := headers["origin"]
		if origin == "" {
			origin = headers["referer"]
		}
		if origin == "" {
			return &VerifyResult{OK: false, Error: "Origin binding required but not provided"}, nil
		}

		originURL, err := url.Parse(origin)
		if err != nil {
			return &VerifyResult{OK: false, Error: "Invalid origin format"}, nil
		}

		audURL, err := url.Parse(challenge.Aud)
		if err != nil {
			return &VerifyResult{OK: false, Error: "Invalid audience URL"}, nil
		}

		if originURL.Scheme+"://"+originURL.Host != audURL.Scheme+"://"+audURL.Host {
			return &VerifyResult{OK: false, Error: "Origin binding mismatch"}, nil
		}
	}

	// Check UA binding
	if challenge.UABind && headers != nil {
		if headers["user-agent"] == "" {
			return &VerifyResult{OK: false, Error: "User-Agent binding required but not provided"}, nil
		}
	}

	// Check replay
	if config.ReplayStore != nil {
		replayKey := fmt.Sprintf("%s:%s", params.Addr, params.Nonce)
		ttl := config.TTLSeconds
		if ttl == 0 {
			ttl = 60
		}

		isReplay, err := config.ReplayStore.Check(replayKey, ttl)
		if err != nil {
			return &VerifyResult{OK: false, Error: fmt.Sprintf("Replay check failed: %v", err)}, nil
		}

		if isReplay {
			return &VerifyResult{OK: false, Error: "Nonce already used (replay detected)"}, nil
		}

		if err := config.ReplayStore.Store(replayKey, ttl); err != nil {
			return &VerifyResult{OK: false, Error: fmt.Sprintf("Replay store failed: %v", err)}, nil
		}
	}

	// Verify signature
	publicKeyBytes, err := base58.Decode(params.Addr)
	if err != nil {
		return &VerifyResult{OK: false, Error: "Invalid address format"}, nil
	}

	signatureBytes, err := base58.Decode(params.Sig)
	if err != nil {
		return &VerifyResult{OK: false, Error: "Invalid signature format"}, nil
	}

	signingString, err := BuildSigningString(&challenge)
	if err != nil {
		return &VerifyResult{OK: false, Error: fmt.Sprintf("Failed to build signing string: %v", err)}, nil
	}

	messageBytes := []byte(signingString)

	if err := crypto.VerifyEd25519(publicKeyBytes, messageBytes, signatureBytes); err != nil {
		return &VerifyResult{OK: false, Error: "Invalid signature"}, nil
	}

	// Check token gate
	if config.TokenGate != nil {
		allowed, err := config.TokenGate(params.Addr)
		if err != nil {
			return &VerifyResult{OK: false, Error: fmt.Sprintf("Token gate error: %v", err)}, nil
		}
		if !allowed {
			return &VerifyResult{OK: false, Error: "Token gate check failed"}, nil
		}
	}

	return &VerifyResult{
		OK:        true,
		Address:   params.Addr,
		Challenge: &challenge,
	}, nil
}