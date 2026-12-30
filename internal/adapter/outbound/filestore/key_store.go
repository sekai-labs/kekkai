package filestore

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

const keyPrefix = "kk_"

var keyNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type keyFile struct {
	Version int                `json:"version"`
	Keys    []domain.KeyRecord `json:"keys"`
}

type KeyStore struct {
	mu      sync.RWMutex
	path    string
	keys    []domain.KeyRecord
	now     func() time.Time
	modTime time.Time
	size    int64
}

func NewKeyStore(path string) (*KeyStore, error) {
	if path == "" {
		return nil, errors.New("key store path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create key store directory: %w", err)
	}

	ks := &KeyStore{
		path: path,
		now:  func() time.Time { return time.Now().UTC() },
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read key store: %w", err)
		}
		ks.recordStatLocked()
		return ks, nil
	}
	if len(data) > 0 {
		var kf keyFile
		if err := json.Unmarshal(data, &kf); err != nil {
			return nil, fmt.Errorf("parse key store: %w", err)
		}
		ks.keys = kf.Keys
	}
	ks.recordStatLocked()
	return ks, nil
}

func (ks *KeyStore) recordStatLocked() {
	if info, err := os.Stat(ks.path); err == nil {
		ks.modTime = info.ModTime()
		ks.size = info.Size()
		return
	}
	ks.modTime = time.Time{}
	ks.size = 0
}

// refreshLocked reloads the key file when another process (for example the
// `kekkai key create/revoke` CLI) has replaced it since the last read.
func (ks *KeyStore) refreshLocked() {
	info, err := os.Stat(ks.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && (!ks.modTime.IsZero() || ks.size != 0) {
			ks.keys = nil
			ks.modTime = time.Time{}
			ks.size = 0
		}
		return
	}
	if info.ModTime().Equal(ks.modTime) && info.Size() == ks.size {
		return
	}
	data, err := os.ReadFile(ks.path)
	if err != nil {
		return
	}
	if len(data) == 0 {
		ks.keys = nil
		ks.modTime = info.ModTime()
		ks.size = info.Size()
		return
	}
	var kf keyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return
	}
	ks.keys = kf.Keys
	ks.modTime = info.ModTime()
	ks.size = info.Size()
}

func (ks *KeyStore) Create(name string, scopes []domain.Scope, expiresAt *time.Time) (string, domain.KeyRecord, error) {
	if !keyNameRegex.MatchString(name) {
		return "", domain.KeyRecord{}, errors.New("key name must be 1-64 chars [a-zA-Z0-9._-] starting with alphanumeric")
	}
	if len(scopes) == 0 {
		return "", domain.KeyRecord{}, errors.New("at least one scope is required")
	}

	dedup := make(map[domain.Scope]struct{}, len(scopes))
	cleanScopes := make([]domain.Scope, 0, len(scopes))
	for _, sc := range scopes {
		parsed, err := domain.ParseScope(string(sc))
		if err != nil {
			return "", domain.KeyRecord{}, err
		}
		if _, ok := dedup[parsed]; !ok {
			dedup[parsed] = struct{}{}
			cleanScopes = append(cleanScopes, parsed)
		}
	}
	sort.Slice(cleanScopes, func(i, j int) bool { return cleanScopes[i] < cleanScopes[j] })

	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		return "", domain.KeyRecord{}, fmt.Errorf("generate random key: %w", err)
	}
	rawKey := keyPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	sum := sha256.Sum256([]byte(rawKey))

	now := ks.now()
	rec := domain.KeyRecord{
		Name:      name,
		HashHex:   hex.EncodeToString(sum[:]),
		Scopes:    cleanScopes,
		CreatedAt: now,
	}
	if expiresAt != nil {
		exp := expiresAt.UTC()
		rec.ExpiresAt = &exp
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.refreshLocked()

	for _, existing := range ks.keys {
		if existing.Name == name {
			return "", domain.KeyRecord{}, fmt.Errorf("key %q already exists", name)
		}
	}

	next := append(append([]domain.KeyRecord(nil), ks.keys...), rec)
	if err := ks.saveLocked(next); err != nil {
		return "", domain.KeyRecord{}, err
	}
	ks.keys = next
	ks.recordStatLocked()
	return rawKey, cloneKeyRecord(rec), nil
}

func (ks *KeyStore) List() []domain.KeyRecord {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.refreshLocked()

	out := make([]domain.KeyRecord, len(ks.keys))
	for i, k := range ks.keys {
		out[i] = cloneKeyRecord(k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (ks *KeyStore) GetByName(name string) (domain.KeyRecord, bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.refreshLocked()

	for _, k := range ks.keys {
		if k.Name == name {
			return cloneKeyRecord(k), true
		}
	}
	return domain.KeyRecord{}, false
}

func (ks *KeyStore) GetByHash(hashHex string) (domain.KeyRecord, bool) {
	candidate, err := hex.DecodeString(strings.TrimSpace(hashHex))
	if err != nil || len(candidate) != sha256.Size {
		return domain.KeyRecord{}, false
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.refreshLocked()

	var matched domain.KeyRecord
	found := false
	for _, k := range ks.keys {
		stored, err := hex.DecodeString(k.HashHex)
		if err != nil || len(stored) != sha256.Size {
			continue
		}
		if subtle.ConstantTimeCompare(candidate, stored) == 1 {
			matched = cloneKeyRecord(k)
			found = true
		}
	}
	return matched, found
}

func (ks *KeyStore) Authenticate(rawKey string) (domain.KeyRecord, bool) {
	if !strings.HasPrefix(rawKey, keyPrefix) || len(rawKey) < len(keyPrefix)+32 {
		return domain.KeyRecord{}, false
	}
	sum := sha256.Sum256([]byte(rawKey))
	rec, ok := ks.GetByHash(hex.EncodeToString(sum[:]))
	if !ok {
		return domain.KeyRecord{}, false
	}
	if !rec.IsActive(ks.now()) {
		return domain.KeyRecord{}, false
	}
	return rec, true
}

func (ks *KeyStore) Revoke(name string) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.refreshLocked()

	next := make([]domain.KeyRecord, len(ks.keys))
	copy(next, ks.keys)

	found := false
	now := ks.now()
	for i := range next {
		if next[i].Name == name {
			if next[i].RevokedAt != nil {
				return fmt.Errorf("key %q is already revoked", name)
			}
			next[i].RevokedAt = &now
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("key %q not found", name)
	}
	if err := ks.saveLocked(next); err != nil {
		return err
	}
	ks.keys = next
	ks.recordStatLocked()
	return nil
}

func (ks *KeyStore) saveLocked(keys []domain.KeyRecord) error {
	kf := keyFile{
		Version: 1,
		Keys:    keys,
	}
	data, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal key store: %w", err)
	}
	data = append(data, '\n')
	return AtomicWriteFile(ks.path, data, 0o600)
}

func cloneKeyRecord(in domain.KeyRecord) domain.KeyRecord {
	out := in
	if in.Scopes != nil {
		out.Scopes = make([]domain.Scope, len(in.Scopes))
		copy(out.Scopes, in.Scopes)
	}
	if in.ExpiresAt != nil {
		t := *in.ExpiresAt
		out.ExpiresAt = &t
	}
	if in.RevokedAt != nil {
		t := *in.RevokedAt
		out.RevokedAt = &t
	}
	return out
}
