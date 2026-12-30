package filestore

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func TestStateStoreCommitAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := NewStateStore(path)
	if err != nil {
		t.Fatalf("NewStateStore failed: %v", err)
	}
	if len(st.Current().Sites) != 0 {
		t.Fatal("expected empty initial state")
	}

	next := domain.NewEmptyState()
	next.Sites["app"] = domain.Site{
		ID:        "app",
		Host:      "app.example.com",
		Upstreams: []string{"198.51.100.10:8080"},
		TLS:       domain.TLSAuto,
	}
	if err := st.Commit(next); err != nil {
		t.Fatalf("Commit failed: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	st2, err := NewStateStore(path)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	cur := st2.Current()
	if cur.Sites["app"].Host != "app.example.com" {
		t.Fatalf("unexpected reloaded site: %+v", cur.Sites["app"])
	}
}

func TestKeyStoreLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	ks, err := NewKeyStore(path)
	if err != nil {
		t.Fatalf("NewKeyStore failed: %v", err)
	}

	exp := time.Now().UTC().Add(time.Hour)
	raw, rec, err := ks.Create("ci-deploy", []domain.Scope{domain.ScopeWrite}, &exp)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if rec.Name != "ci-deploy" {
		t.Fatalf("unexpected key name: %q", rec.Name)
	}

	if _, ok := ks.GetByName("ci-deploy"); !ok {
		t.Fatal("GetByName failed")
	}
	sum := sha256.Sum256([]byte(raw))
	if _, ok := ks.GetByHash(hex.EncodeToString(sum[:])); !ok {
		t.Fatal("GetByHash failed")
	}
	if _, ok := ks.Authenticate(raw); !ok {
		t.Fatal("Authenticate failed")
	}

	if err := ks.Revoke("ci-deploy"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if _, ok := ks.Authenticate(raw); ok {
		t.Fatal("expected revoked key to fail Authenticate")
	}

	ks2, err := NewKeyStore(path)
	if err != nil {
		t.Fatalf("reload KeyStore failed: %v", err)
	}
	if len(ks2.List()) != 1 {
		t.Fatalf("expected 1 key after reload, got %d", len(ks2.List()))
	}
}

func TestKeyStoreRefreshesFromDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys.json")
	reader, err := NewKeyStore(path)
	if err != nil {
		t.Fatalf("NewKeyStore failed: %v", err)
	}
	writer, err := NewKeyStore(path)
	if err != nil {
		t.Fatalf("NewKeyStore failed: %v", err)
	}

	raw, _, err := writer.Create("live-key", []domain.Scope{domain.ScopeRead}, nil)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	sum := sha256.Sum256([]byte(raw))
	hash := hex.EncodeToString(sum[:])
	if _, ok := reader.GetByHash(hash); !ok {
		t.Fatal("expected key created by another instance to become visible")
	}
	if _, ok := reader.Authenticate(raw); !ok {
		t.Fatal("expected Authenticate to see new key")
	}

	if err := writer.Revoke("live-key"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if _, ok := reader.Authenticate(raw); ok {
		t.Fatal("expected revocation by another instance to become visible")
	}
}

func TestFileStoreNoLeak(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStateStore(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	beforeG := runtime.NumGoroutine()

	s := domain.NewEmptyState()
	s.Sites["s1"] = domain.Site{ID: "s1", Host: "s1.example.com", Upstreams: []string{"198.51.100.1:80"}, TLS: domain.TLSOff}
	for i := 0; i < 50; i++ {
		if err := st.Commit(s); err != nil {
			t.Fatal(err)
		}
		_ = st.Current()
	}

	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", beforeG, afterG)
	}
}

func BenchmarkStateStoreCurrent(b *testing.B) {
	st, err := NewStateStore(filepath.Join(b.TempDir(), "state.json"))
	if err != nil {
		b.Fatal(err)
	}
	s := domain.NewEmptyState()
	s.Sites["s1"] = domain.Site{ID: "s1", Host: "s1.example.com", Upstreams: []string{"198.51.100.1:80"}, TLS: domain.TLSOff}
	if err := st.Commit(s); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = st.Current()
	}
}

func BenchmarkKeyStoreAuthenticate(b *testing.B) {
	ks, err := NewKeyStore(filepath.Join(b.TempDir(), "keys.json"))
	if err != nil {
		b.Fatal(err)
	}
	raw, _, err := ks.Create("bench-key", []domain.Scope{domain.ScopeAdmin}, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := ks.Authenticate(raw); !ok {
			b.Fatal("auth failed")
		}
	}
}
