package core

import "time"

// Challenge represents an OpenKitx403 authentication challenge
type Challenge struct {
	V          int                    `json:"v"`
	Alg        string                 `json:"alg"`
	Nonce      string                 `json:"nonce"`
	Ts         string                 `json:"ts"`
	Aud        string                 `json:"aud"`
	Method     string                 `json:"method"`
	Path       string                 `json:"path"`
	UABind     bool                   `json:"uaBind"`
	OriginBind bool                   `json:"originBind"`
	ServerID   string                 `json:"serverId"`
	Exp        string                 `json:"exp"`
	Ext        map[string]interface{} `json:"ext"`
}

// AuthorizationParams contains parsed authorization header parameters
type AuthorizationParams struct {
	Addr      string
	Sig       string
	Challenge string
	Ts        string
	Nonce     string
	Bind      string
}

// VerifyResult contains the result of authorization verification
type VerifyResult struct {
	OK        bool
	Address   string
	Challenge *Challenge
	Error     string
}

// Config holds configuration for OpenKitx403
type Config struct {
	Audience          string
	Issuer            string
	TTLSeconds        int
	ClockSkewSeconds  int
	BindMethodPath    bool
	OriginBinding     bool
	UABinding         bool
	ReplayStore       ReplayStore
	TokenGate         func(address string) (bool, error)
}

// ReplayStore interface for replay attack prevention
type ReplayStore interface {
	Check(key string, ttlSeconds int) (bool, error)
	Store(key string, ttlSeconds int) error
}

// InMemoryReplayStore is a simple in-memory implementation of ReplayStore
type InMemoryReplayStore struct {
	cache   map[string]time.Time
	maxSize int
}

// NewInMemoryReplayStore creates a new in-memory replay store
func NewInMemoryReplayStore() *InMemoryReplayStore {
	return &InMemoryReplayStore{
		cache:   make(map[string]time.Time),
		maxSize: 10000,
	}
}

// Check verifies if a nonce has been used
func (s *InMemoryReplayStore) Check(key string, ttlSeconds int) (bool, error) {
	expiry, exists := s.cache[key]
	if !exists {
		return false, nil
	}

	if time.Now().After(expiry) {
		delete(s.cache, key)
		return false, nil
	}

	return true, nil
}

// Store stores a nonce with expiry
func (s *InMemoryReplayStore) Store(key string, ttlSeconds int) error {
	// Simple LRU: remove oldest if at capacity
	if len(s.cache) >= s.maxSize {
		var oldestKey string
		var oldestTime time.Time
		first := true

		for k, v := range s.cache {
			if first || v.Before(oldestTime) {
				oldestKey = k
				oldestTime = v
				first = false
			}
		}

		if oldestKey != "" {
			delete(s.cache, oldestKey)
		}
	}

	s.cache[key] = time.Now().Add(time.Duration(ttlSeconds) * time.Second)

	// Periodic cleanup (1% chance)
	if len(s.cache) > 0 && time.Now().UnixNano()%100 == 0 {
		s.cleanup()
	}

	return nil
}

func (s *InMemoryReplayStore) cleanup() {
	now := time.Now()
	for k, v := range s.cache {
		if now.After(v) {
			delete(s.cache, k)
		}
	}
}

// Clear removes all entries from the replay store
func (s *InMemoryReplayStore) Clear() {
	s.cache = make(map[string]time.Time)
}