package cookie

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCookieSignAndVerify(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	v := NewVerifier([]byte("0123456789abcdef0123456789abcdef"))
	v.now = func() time.Time { return now }

	tok, err := v.Issue("user-42", "192.0.2.10", 5*time.Minute)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}

	sub, ok := v.Verify(tok, "192.0.2.10", true)
	if !ok || sub != "user-42" {
		t.Fatalf("expected valid cookie for user-42, got ok=%v sub=%q", ok, sub)
	}

	if _, ok := v.Verify(tok, "192.0.2.99", true); ok {
		t.Fatal("expected IP mismatch to fail when bindIP=true")
	}

	if sub, ok := v.Verify(tok, "192.0.2.99", false); !ok || sub != "user-42" {
		t.Fatalf("expected valid cookie when bindIP=false, got ok=%v sub=%q", ok, sub)
	}

	tampered := tok[:len(tok)-2] + "aa"
	if _, ok := v.Verify(tampered, "192.0.2.10", true); ok {
		t.Fatal("expected tampered token to fail")
	}

	now = now.Add(5 * time.Minute)
	if _, ok := v.Verify(tok, "192.0.2.10", true); ok {
		t.Fatal("expected token to be invalid at its expiry timestamp")
	}
	now = now.Add(time.Minute)
	if _, ok := v.Verify(tok, "192.0.2.10", true); ok {
		t.Fatal("expected expired token to fail")
	}
}

func TestCookieFailClosedWhenUnconfigured(t *testing.T) {
	v := NewVerifier(nil)
	if v.IsConfigured() {
		t.Fatal("expected unconfigured verifier")
	}
	if _, err := v.Issue("sub", "127.0.0.1", time.Minute); err == nil {
		t.Fatal("expected Issue error when unconfigured")
	}
	if _, ok := v.Verify("v1.9999999999.127.0.0.1.c3Vi.abc.def", "127.0.0.1", false); ok {
		t.Fatal("expected Verify false when unconfigured")
	}
}

func TestCookieNoLeak(t *testing.T) {
	v := NewVerifier([]byte(strings.Repeat("k", 32)))
	runtime.GC()
	beforeG := runtime.NumGoroutine()

	for i := 0; i < 2000; i++ {
		tok, err := v.Issue("bench", "203.0.113.5", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := v.Verify(tok, "203.0.113.5", true); !ok {
			t.Fatal("verify failed")
		}
	}

	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > beforeG+2 {
		t.Fatalf("goroutine leak: before=%d after=%d", beforeG, afterG)
	}
}

func BenchmarkCookieIssue(b *testing.B) {
	v := NewVerifier([]byte(strings.Repeat("k", 32)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := v.Issue("user-1", "203.0.113.5", time.Hour); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCookieVerify(b *testing.B) {
	v := NewVerifier([]byte(strings.Repeat("k", 32)))
	tok, err := v.Issue("user-1", "203.0.113.5", time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := v.Verify(tok, "203.0.113.5", true); !ok {
			b.Fatal("verify failed")
		}
	}
}
