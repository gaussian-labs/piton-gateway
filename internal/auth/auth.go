package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/gaussian-labs/piton-gateway/internal/config"
)

type Authenticator struct {
	keys []keyEntry
}

type keyEntry struct {
	hashBytes [32]byte
	cfg       *config.VirtualKeyConfig
}

func NewAuthenticator(vks []config.VirtualKeyConfig) *Authenticator {
	entries := make([]keyEntry, 0, len(vks))
	for i := range vks {
		b, err := hex.DecodeString(vks[i].KeySHA256)
		if err != nil || len(b) != 32 {
			continue
		}
		var arr [32]byte
		copy(arr[:], b)
		entries = append(entries, keyEntry{
			hashBytes: arr,
			cfg:       &vks[i],
		})
	}
	return &Authenticator{keys: entries}
}

// ExtractToken reads a ptn_* virtual key from Authorization: Bearer or x-api-key.
func ExtractToken(r *http.Request) string {
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
			return strings.TrimSpace(authz[7:])
		}
	}
	if xKey := strings.TrimSpace(r.Header.Get("x-api-key")); xKey != "" {
		return xKey
	}
	return ""
}

// Authenticate validates the inbound virtual key using constant-time SHA-256 comparison.
func (a *Authenticator) Authenticate(r *http.Request) (*config.VirtualKeyConfig, bool) {
	token := ExtractToken(r)
	if token == "" {
		return nil, false
	}
	sum := sha256.Sum256([]byte(token))
	var matched *config.VirtualKeyConfig
	for i := range a.keys {
		if subtle.ConstantTimeCompare(sum[:], a.keys[i].hashBytes[:]) == 1 {
			matched = a.keys[i].cfg
		}
	}
	return matched, matched != nil
}

// StripInboundAuth removes all client auth headers so virtual keys never leak upstream.
func StripInboundAuth(h http.Header) {
	h.Del("Authorization")
	h.Del("x-api-key")
	h.Del("X-Api-Key")
	h.Del("x-goog-api-key")
}

// GenerateKey returns a new ptn_<32-hex> key and its lowercase hex SHA-256 hash.
func GenerateKey() (plaintext string, sha256Hex string, err error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	plaintext = "ptn_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plaintext))
	return plaintext, hex.EncodeToString(sum[:]), nil
}
