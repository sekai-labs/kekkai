package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sekai-labs/kekkai/internal/adapter/outbound/config"
)

func writeTempConfig(t *testing.T, dataDir string) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "kekkai.yaml")
	content := "listen: \"127.0.0.1:9443\"\ndata_dir: \"" + dataDir + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfgPath
}

func TestKeyCreateListRevoke(t *testing.T) {
	dataDir := t.TempDir()
	cfgPath := writeTempConfig(t, dataDir)

	var out, errBuf bytes.Buffer
	if err := runWithIO([]string{"key", "create", "-config", cfgPath, "-name", "ci-bot", "-scopes", "read,write", "-ttl", "24h"}, &out, &errBuf); err != nil {
		t.Fatalf("key create: %v", err)
	}
	if !strings.Contains(out.String(), `Created API key "ci-bot"`) || !strings.Contains(out.String(), "kk_") {
		t.Fatalf("unexpected create output: %s", out.String())
	}

	out.Reset()
	if err := runWithIO([]string{"key", "list", "-config", cfgPath}, &out, &errBuf); err != nil {
		t.Fatalf("key list: %v", err)
	}
	if !strings.Contains(out.String(), "ci-bot") || !strings.Contains(out.String(), "active") {
		t.Fatalf("unexpected list output: %s", out.String())
	}

	out.Reset()
	if err := runWithIO([]string{"key", "revoke", "-config", cfgPath, "-name", "ci-bot"}, &out, &errBuf); err != nil {
		t.Fatalf("key revoke: %v", err)
	}
	if !strings.Contains(out.String(), `Revoked API key "ci-bot"`) {
		t.Fatalf("unexpected revoke output: %s", out.String())
	}

	out.Reset()
	if err := runWithIO([]string{"key", "list", "-config", cfgPath}, &out, &errBuf); err != nil {
		t.Fatalf("key list after revoke: %v", err)
	}
	if !strings.Contains(out.String(), "revoked") {
		t.Fatalf("expected revoked status in list output: %s", out.String())
	}
}

func TestKeyErrors(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := runWithIO([]string{"key"}, &out, &errBuf); err == nil {
		t.Fatal("expected error for missing key subcommand")
	}
	if err := runWithIO([]string{"key", "unknown"}, &out, &errBuf); err == nil {
		t.Fatal("expected error for unknown key subcommand")
	}
	if err := runWithIO([]string{"key", "create"}, &out, &errBuf); err == nil {
		t.Fatal("expected error for missing -name")
	}
	if err := runWithIO([]string{"key", "revoke"}, &out, &errBuf); err == nil {
		t.Fatal("expected error for missing -name on revoke")
	}
}

func TestOpenListenerUnix(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "sub", "kekkai.sock")
	ln, err := openListener("unix://"+sock, 0o600)
	if err != nil {
		t.Fatalf("openListener unix: %v", err)
	}
	_ = ln.Close()
}

func TestBuildTrafficStoreLeak(t *testing.T) {
	runtime.GC()
	baseG := runtime.NumGoroutine()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	for i := 0; i < 20; i++ {
		st, err := buildTrafficStore(config.TrafficControlConfig{
			Backend:       "local",
			MaxKeys:       128,
			SweepInterval: "50ms",
			KeyTTL:        "1s",
		})
		if err != nil {
			t.Fatalf("buildTrafficStore: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}

	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	if afterG := runtime.NumGoroutine(); afterG > baseG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", baseG, afterG)
	}
	if mAfter.HeapAlloc > mBefore.HeapAlloc+8<<20 {
		t.Fatalf("heap growth: before=%d after=%d", mBefore.HeapAlloc, mAfter.HeapAlloc)
	}
}

func BenchmarkKeyCreateListRevoke(b *testing.B) {
	dataDir := b.TempDir()
	cfgPath := filepath.Join(b.TempDir(), "kekkai.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: \"127.0.0.1:9443\"\ndata_dir: \""+dataDir+"\"\n"), 0o600); err != nil {
		b.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out.Reset()
		errBuf.Reset()
		if err := runWithIO([]string{"key", "list", "-config", cfgPath}, &out, &errBuf); err != nil {
			b.Fatal(err)
		}
	}
}
