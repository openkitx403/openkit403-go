package test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openkitx403/openkit403-go/internal/util"
	"github.com/openkitx403/openkit403-go/pkg/core"
)

func TestGenerateNonce(t *testing.T) {
	nonce1, err := util.GenerateNonce()
	if err != nil {
		t.Fatalf("Failed to generate nonce: %v", err)
	}

	nonce2, err := util.GenerateNonce()
	if err != nil {
		t.Fatalf("Failed to generate nonce: %v", err)
	}

	if nonce1 == nonce2 {
		t.Error("Generated nonces should be unique")
	}

	if len(nonce1) == 0 {
		t.Error("Nonce should not be empty")
	}
}

func TestBase64URLEncode(t *testing.T) {
	data := []byte("hello world")
	encoded := util.Base64URLEncode(data)

	// Should not contain padding
	if strings.Contains(encoded, "=") {
		t.Error("Base64URL should not contain padding")
	}

	// Should be decodable
	decoded, err := util.Base64URLDecode(encoded)
	if err != nil {
		t.Fatalf("Failed to decode: %v", err)
	}

	if string(decoded) != string(data) {
		t.Errorf("Decode mismatch: got %s, want %s", decoded, data)
	}
}

func TestCreateChallenge(t *testing.T) {
	config := &core.Config{
		Audience:   "https://api.example.com",
		Issuer:     "test-server",
		TTLSeconds: 60,
	}

	headerValue, challenge, err := core.CreateChallenge("GET", "/api/test", config, nil)
	if err != nil {
		t.Fatalf("Failed to create challenge: %v", err)
	}

	// Check header format
	if !strings.HasPrefix(headerValue, "OpenKitx403") {
		t.Error("Header should start with OpenKitx403")
	}

	// Check challenge fields
	if challenge.V != 1 {
		t.Errorf("Version should be 1, got %d", challenge.V)
	}

	if challenge.Alg != "ed25519-solana" {
		t.Errorf("Algorithm should be ed25519-solana, got %s", challenge.Alg)
	}

	if challenge.Method != "GET" {
		t.Errorf("Method should be GET, got %s", challenge.Method)
	}

	if challenge.Path != "/api/test" {
		t.Errorf("Path should be /api/test, got %s", challenge.Path)
	}

	if challenge.Aud != config.Audience {
		t.Errorf("Audience mismatch: got %s, want %s", challenge.Aud, config.Audience)
	}

	if challenge.ServerID != config.Issuer {
		t.Errorf("ServerID mismatch: got %s, want %s", challenge.ServerID, config.Issuer)
	}

	// Check timestamps
	if challenge.Ts == "" {
		t.Error("Timestamp should not be empty")
	}

	if challenge.Exp == "" {
		t.Error("Expiry should not be empty")
	}
}

func TestBuildSigningString(t *testing.T) {
	challenge := &core.Challenge{
		V:          1,
		Alg:        "ed25519-solana",
		Nonce:      "test123",
		Ts:         "2024-01-01T00:00:00Z",
		Aud:        "https://api.example.com",
		Method:     "GET",
		Path:       "/api/test",
		UABind:     false,
		OriginBind: false,
		ServerID:   "test-server",
		Exp:        "2024-01-01T00:01:00Z",
		Ext:        make(map[string]interface{}),
	}

	signingString, err := core.BuildSigningString(challenge)
	if err != nil {
		t.Fatalf("Failed to build signing string: %v", err)
	}

	// Check format
	lines := strings.Split(signingString, "\n")
	if lines[0] != "OpenKitx403 Challenge" {
		t.Errorf("First line should be 'OpenKitx403 Challenge', got %s", lines[0])
	}

	if !strings.Contains(signingString, "domain: https://api.example.com") {
		t.Error("Should contain domain line")
	}

	if !strings.Contains(signingString, "server: test-server") {
		t.Error("Should contain server line")
	}

	if !strings.Contains(signingString, "payload:") {
		t.Error("Should contain payload line")
	}

	// Check that payload is valid JSON
	payloadLine := lines[len(lines)-1]
	payloadJSON := strings.TrimPrefix(payloadLine, "payload: ")
	
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(payloadJSON), &parsed); err != nil {
		t.Errorf("Payload should be valid JSON: %v", err)
	}
}

func TestParseAuthorizationHeader(t *testing.T) {
	tests := []struct {
		name    string
		header  string
		wantErr bool
	}{
		{
			name:    "valid header",
			header:  `OpenKitx403 addr="7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU", sig="abc123", challenge="xyz789", ts="2024-01-01T00:00:00Z", nonce="nonce123"`,
			wantErr: false,
		},
		{
			name:    "missing addr",
			header:  `OpenKitx403 sig="abc123", challenge="xyz789", ts="2024-01-01T00:00:00Z", nonce="nonce123"`,
			wantErr: true,
		},
		{
			name:    "wrong prefix",
			header:  `Bearer token123`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params, err := core.ParseAuthorizationHeader(tt.header)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseAuthorizationHeader() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if !tt.wantErr && params == nil {
				t.Error("Expected params to be non-nil")
			}
		})
	}
}

func TestInMemoryReplayStore(t *testing.T) {
	store := core.NewInMemoryReplayStore()

	key := "test:nonce123"
	ttl := 60

	// First check should return false
	exists, err := store.Check(key, ttl)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if exists {
		t.Error("Key should not exist yet")
	}

	// Store the key
	if err := store.Store(key, ttl); err != nil {
		t.Fatalf("Store failed: %v", err)
	}

	// Second check should return true
	exists, err = store.Check(key, ttl)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !exists {
		t.Error("Key should exist after storing")
	}
}

func TestReplayStoreExpiry(t *testing.T) {
	store := core.NewInMemoryReplayStore()

	key := "test:nonce456"
	ttl := 1 // 1 second

	// Store with short TTL
	if err := store.Store(key, ttl); err != nil {
		t.Fatalf("Store failed: %v", err)
	}

	// Should exist immediately
	exists, err := store.Check(key, ttl)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !exists {
		t.Error("Key should exist")
	}

	// Wait for expiry
	time.Sleep(2 * time.Second)

	// Should not exist after expiry
	exists, err = store.Check(key, ttl)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if exists {
		t.Error("Key should not exist after expiry")
	}
}

func TestCanonicalJSON(t *testing.T) {
	challenge := &core.Challenge{
		V:          1,
		Alg:        "ed25519-solana",
		Nonce:      "test",
		Ts:         "2024-01-01T00:00:00Z",
		Aud:        "https://api.example.com",
		Method:     "GET",
		Path:       "/test",
		UABind:     false,
		OriginBind: false,
		ServerID:   "server",
		Exp:        "2024-01-01T00:01:00Z",
		Ext:        map[string]interface{}{"key": "value"},
	}

	// Build signing string twice
	str1, err := core.BuildSigningString(challenge)
	if err != nil {
		t.Fatalf("First build failed: %v", err)
	}

	str2, err := core.BuildSigningString(challenge)
	if err != nil {
		t.Fatalf("Second build failed: %v", err)
	}

	// Should be identical (deterministic)
	if str1 != str2 {
		t.Error("Signing strings should be deterministic")
	}

	// Should not contain extra whitespace
	if strings.Contains(str1, "  ") {
		t.Error("Should not contain double spaces")
	}
}