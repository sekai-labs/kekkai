package auditlog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

func TestAuditLoggerFileAndWriter(t *testing.T) {
	var buf bytes.Buffer
	wl := NewWriterLogger(&buf)
	if err := wl.Log(domain.AuditEvent{
		Action: "site.upsert",
		SiteID: "app",
		Result: "ok",
	}); err != nil {
		t.Fatalf("Log failed: %v", err)
	}

	var ev domain.AuditEvent
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &ev); err != nil {
		t.Fatalf("unmarshal logged line failed: %v", err)
	}
	if ev.KeyName != "anonymous" || ev.Timestamp == "" || ev.Action != "site.upsert" {
		t.Fatalf("unexpected logged event: %+v", ev)
	}

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	fl, err := NewFileLogger(path)
	if err != nil {
		t.Fatalf("NewFileLogger failed: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = fl.Log(domain.AuditEvent{KeyName: "k1", Action: "apply", Result: "ok"})
			}
		}()
	}
	wg.Wait()
	if err := fl.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 320 {
		t.Fatalf("expected 320 lines, got %d", len(lines))
	}
}

func TestAuditLoggerNoLeak(t *testing.T) {
	var buf bytes.Buffer
	l := NewWriterLogger(&buf)
	runtime.GC()
	beforeG := runtime.NumGoroutine()

	for i := 0; i < 500; i++ {
		if err := l.Log(domain.AuditEvent{KeyName: "k1", Action: "test", Result: "ok"}); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
	}

	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", beforeG, afterG)
	}
}

func BenchmarkAuditLoggerLog(b *testing.B) {
	var buf bytes.Buffer
	l := NewWriterLogger(&buf)
	ev := domain.AuditEvent{KeyName: "admin", Action: "site.upsert", SiteID: "s1", Result: "ok"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf.Reset()
		if err := l.Log(ev); err != nil {
			b.Fatal(err)
		}
	}
}
