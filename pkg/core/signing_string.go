package core

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// BuildSigningString creates the canonical signing string from a challenge
// This MUST match the Python implementation byte-for-byte
func BuildSigningString(challenge *Challenge) (string, error) {
	// Create sorted JSON payload (no spaces, sorted keys)
	payload, err := canonicalJSON(challenge)
	if err != nil {
		return "", fmt.Errorf("failed to create canonical JSON: %w", err)
	}

	lines := []string{
		"OpenKitx403 Challenge",
		"",
		fmt.Sprintf("domain: %s", challenge.Aud),
		fmt.Sprintf("server: %s", challenge.ServerID),
		fmt.Sprintf("nonce: %s", challenge.Nonce),
		fmt.Sprintf("ts: %s", challenge.Ts),
		fmt.Sprintf("method: %s", challenge.Method),
		fmt.Sprintf("path: %s", challenge.Path),
		"",
		fmt.Sprintf("payload: %s", payload),
	}

	return strings.Join(lines, "\n"), nil
}

// canonicalJSON creates deterministic JSON with sorted keys and no whitespace
func canonicalJSON(challenge *Challenge) (string, error) {
	// Create a map with all fields
	m := map[string]interface{}{
		"v":          challenge.V,
		"alg":        challenge.Alg,
		"nonce":      challenge.Nonce,
		"ts":         challenge.Ts,
		"aud":        challenge.Aud,
		"method":     challenge.Method,
		"path":       challenge.Path,
		"uaBind":     challenge.UABind,
		"originBind": challenge.OriginBind,
		"serverId":   challenge.ServerID,
		"exp":        challenge.Exp,
		"ext":        challenge.Ext,
	}

	// Sort keys
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Build JSON manually to ensure exact format
	var sb strings.Builder
	sb.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`"`)
		sb.WriteString(k)
		sb.WriteString(`":`)
		
		v := m[k]
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		sb.Write(b)
	}
	sb.WriteString("}")

	return sb.String(), nil
}