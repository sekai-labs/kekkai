package domain

import (
	"fmt"
	"strings"
	"time"
)

type Scope string

const (
	ScopeRead  Scope = "read"
	ScopeWrite Scope = "write"
	ScopeAdmin Scope = "admin"
)

type KeyRecord struct {
	Name      string     `json:"name"`
	HashHex   string     `json:"hash_sha256"`
	Scopes    []Scope    `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

func (k KeyRecord) IsActive(now time.Time) bool {
	if k.RevokedAt != nil {
		return false
	}
	if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return false
	}
	return true
}

func (k KeyRecord) HasScope(required Scope) bool {
	for _, s := range k.Scopes {
		switch s {
		case ScopeAdmin:
			return true
		case ScopeWrite:
			if required == ScopeWrite || required == ScopeRead {
				return true
			}
		case ScopeRead:
			if required == ScopeRead {
				return true
			}
		}
	}
	return false
}

func ParseScope(s string) (Scope, error) {
	switch Scope(strings.ToLower(strings.TrimSpace(s))) {
	case ScopeRead:
		return ScopeRead, nil
	case ScopeWrite:
		return ScopeWrite, nil
	case ScopeAdmin:
		return ScopeAdmin, nil
	default:
		return "", fmt.Errorf("invalid scope %q (must be read, write, or admin)", s)
	}
}
