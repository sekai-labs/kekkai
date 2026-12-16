package traffic

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type stubCookieVerifier struct {
	validToken string
	subject    string
	wantIP     string
}

func (s stubCookieVerifier) Issue(subject, clientIP string, ttl time.Duration) (string, error) {
	return s.validToken, nil
}

func (s stubCookieVerifier) Verify(token, clientIP string, bindIP bool) (string, bool) {
	if token != s.validToken {
		return "", false
	}
	if bindIP && clientIP != s.wantIP {
		return "", false
	}
	return s.subject, true
}

func TestExtractKeyModes(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/api/v1/items", nil)
	req.RemoteAddr = "198.51.100.42:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	req.Header.Set("X-Api-Key", "tok-123")
	req.AddCookie(&http.Cookie{Name: "gate", Value: "signed-ok"})

	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModeOff}, nil); ok || k != "" {
		t.Fatalf("expected off mode empty, got %q %v", k, ok)
	}
	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModeGlobal}, nil); !ok || k != "site1:global" {
		t.Fatalf("unexpected global key: %q %v", k, ok)
	}
	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModePerIP}, nil); !ok || k != "site1:ip:198.51.100.42" {
		t.Fatalf("unexpected per_ip key: %q %v", k, ok)
	}
	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModePerIP, UseForwardedIP: true}, nil); !ok || k != "site1:ip:203.0.113.9" {
		t.Fatalf("unexpected forwarded per_ip key: %q %v", k, ok)
	}
	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModePerIPSubnet, SubnetPrefix: 24}, nil); !ok || k != "site1:subnet:198.51.100.0" {
		t.Fatalf("unexpected subnet key: %q %v", k, ok)
	}
	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModePerHeader, HeaderName: "X-Api-Key"}, nil); !ok || k != "site1:hdr:tok-123" {
		t.Fatalf("unexpected header key: %q %v", k, ok)
	}
	v := stubCookieVerifier{validToken: "signed-ok", subject: "user-7", wantIP: "198.51.100.42"}
	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModePerCookie, CookieName: "gate", RequireValidCookie: true, BindIP: true}, v); !ok || k != "site1:cookie:user-7" {
		t.Fatalf("unexpected cookie key: %q %v", k, ok)
	}
	vBad := stubCookieVerifier{validToken: "other", subject: "user-7", wantIP: "198.51.100.42"}
	if k, ok := ExtractKey(req, "site1", KeySpec{Mode: domain.KeyModePerCookie, CookieName: "gate", RequireValidCookie: true}, vBad); ok || k != "" {
		t.Fatalf("expected invalid cookie rejection, got %q %v", k, ok)
	}
}

func TestMatchRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://example.com/api/login", nil)
	if !MatchRequest(req, []string{"/api/*"}, []string{"POST"}) {
		t.Fatal("expected match")
	}
	if MatchRequest(req, []string{"/admin/*"}, []string{"POST"}) {
		t.Fatal("expected path mismatch")
	}
	if MatchRequest(req, []string{"/api/*"}, []string{"GET"}) {
		t.Fatal("expected method mismatch")
	}
}

func BenchmarkExtractKeyPerIP(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/test", nil)
	req.RemoteAddr = "198.51.100.42:12345"
	spec := KeySpec{Mode: domain.KeyModePerIP}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ExtractKey(req, "site1", spec, nil)
	}
}
