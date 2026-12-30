package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type mockSiteService struct {
	mu        sync.Mutex
	sites     map[string]domain.Site
	streams   map[string]domain.Stream
	putErr    error
	deleteErr error
	applyErr  error
	review    domain.ResourceReview
}

func newMockSiteService() *mockSiteService {
	return &mockSiteService{
		sites:   make(map[string]domain.Site),
		streams: make(map[string]domain.Stream),
		review: domain.ResourceReview{
			Status:        "ok",
			ActiveSites:   1,
			MaxSites:      256,
			ActiveKeys:    10,
			MaxKeys:       10000,
			AdaptiveScale: 1.0,
			Snapshot: domain.HealthSnapshot{
				CPURatio:     0.25,
				MemRatio:     0.40,
				MemorySource: "cgroup_v2",
				CPUSource:    "cgroup_v2",
			},
		},
	}
}

func (m *mockSiteService) ListSites() []domain.Site {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := domain.State{Version: 1, Sites: m.sites}
	return st.SortedSites()
}

func (m *mockSiteService) GetSite(id string) (domain.Site, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sites[id]
	if !ok {
		return domain.Site{}, domain.ErrNotFound
	}
	return s.Clone(), nil
}

func (m *mockSiteService) PutSite(_ context.Context, _ string, site domain.Site) (string, error) {
	if m.putErr != nil {
		return "", m.putErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sites[site.ID] = site.Clone()
	return "hash-" + site.ID, nil
}

func (m *mockSiteService) DeleteSite(_ context.Context, _, id string) (string, error) {
	if m.deleteErr != nil {
		return "", m.deleteErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sites[id]; !ok {
		return "", domain.ErrNotFound
	}
	delete(m.sites, id)
	return "hash-del-" + id, nil
}

func (m *mockSiteService) ListStreams() []domain.Stream {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := domain.State{Version: 1, Streams: m.streams}
	return st.SortedStreams()
}

func (m *mockSiteService) GetStream(id string) (domain.Stream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[id]
	if !ok {
		return domain.Stream{}, domain.ErrNotFound
	}
	return s.Clone(), nil
}

func (m *mockSiteService) PutStream(_ context.Context, _ string, stream domain.Stream) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.streams[stream.ID] = stream.Clone()
	return "hash-stream-" + stream.ID, nil
}

func (m *mockSiteService) DeleteStream(_ context.Context, _, id string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.streams[id]; !ok {
		return "", domain.ErrNotFound
	}
	delete(m.streams, id)
	return "hash-del-stream-" + id, nil
}

func (m *mockSiteService) ApplySites(_ context.Context, _ string, sites []domain.Site) (string, error) {
	if m.applyErr != nil {
		return "", m.applyErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make(map[string]domain.Site, len(sites))
	for _, s := range sites {
		next[s.ID] = s.Clone()
	}
	m.sites = next
	return "hash-apply", nil
}

func (m *mockSiteService) ReviewResources() domain.ResourceReview {
	return m.review
}

type mockKeyRepo struct {
	mu   sync.Mutex
	keys map[string]domain.KeyRecord
}

func newMockKeyRepo() *mockKeyRepo {
	return &mockKeyRepo{keys: make(map[string]domain.KeyRecord)}
}

func (r *mockKeyRepo) addKey(raw, name string, scopes []domain.Scope, expired, revoked bool) {
	sum := sha256.Sum256([]byte(raw))
	h := hex.EncodeToString(sum[:])
	rec := domain.KeyRecord{
		Name:      name,
		HashHex:   h,
		Scopes:    scopes,
		CreatedAt: time.Now().UTC().Add(-time.Hour),
	}
	if expired {
		exp := time.Now().UTC().Add(-time.Minute)
		rec.ExpiresAt = &exp
	}
	if revoked {
		rev := time.Now().UTC().Add(-time.Minute)
		rec.RevokedAt = &rev
	}
	r.mu.Lock()
	r.keys[h] = rec
	r.mu.Unlock()
}

func (r *mockKeyRepo) GetByHash(hashHex string) (domain.KeyRecord, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.keys[hashHex]
	return rec, ok
}

type mockAuditSink struct {
	mu     sync.Mutex
	events []domain.AuditEvent
}

func (a *mockAuditSink) Log(ev domain.AuditEvent) error {
	a.mu.Lock()
	a.events = append(a.events, ev)
	a.mu.Unlock()
	return nil
}

type mockMetricsSink struct {
	mu       sync.Mutex
	requests int
	rejected int
}

func (m *mockMetricsSink) RecordRequest(_, _ string, _ int, _ time.Duration) {
	m.mu.Lock()
	m.requests++
	m.mu.Unlock()
}

func (m *mockMetricsSink) RecordRateLimitRejection(_ string) {
	m.mu.Lock()
	m.rejected++
	m.mu.Unlock()
}

func newTestHTTPServer(t *testing.T, rl RateLimitConfig) (*Server, *mockSiteService, *mockKeyRepo) {
	t.Helper()
	sites := newMockSiteService()
	keys := newMockKeyRepo()
	keys.addKey("read-tok", "reader", []domain.Scope{domain.ScopeRead}, false, false)
	keys.addKey("write-tok", "writer", []domain.Scope{domain.ScopeWrite}, false, false)
	keys.addKey("expired-tok", "expired", []domain.Scope{domain.ScopeAdmin}, true, false)
	keys.addKey("revoked-tok", "revoked", []domain.Scope{domain.ScopeAdmin}, false, true)

	if rl.PerIPRPS == 0 {
		rl = RateLimitConfig{PerIPRPS: 1000, PerIPBurst: 1000, PerKeyRPS: 1000, PerKeyBurst: 1000}
	}

	srv, err := NewServer(Config{
		Sites:      sites,
		Keys:       keys,
		Audit:      &mockAuditSink{},
		Metrics:    &mockMetricsSink{},
		RateLimits: rl,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, sites, keys
}

func doReq(t *testing.T, h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.RemoteAddr = "127.0.0.1:54321"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestControlAPIEndpointsAuthAndValidation(t *testing.T) {
	srv, sites, _ := newTestHTTPServer(t, RateLimitConfig{})

	if res := doReq(t, srv, http.MethodGet, "/healthz", "", ""); res.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", res.Code)
	}

	if res := doReq(t, srv, http.MethodGet, "/v1/sites", "", ""); res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", res.Code)
	}
	if res := doReq(t, srv, http.MethodGet, "/v1/sites", "expired-tok", ""); res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired token, got %d", res.Code)
	}
	if res := doReq(t, srv, http.MethodGet, "/v1/sites", "revoked-tok", ""); res.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d", res.Code)
	}

	putBody := `{"host":"app.example.com","upstreams":["http://10.0.0.2:8080"],"tls":"auto"}`
	if res := doReq(t, srv, http.MethodPut, "/v1/sites/app", "read-tok", putBody); res.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read token on PUT, got %d", res.Code)
	}

	if res := doReq(t, srv, http.MethodPut, "/v1/sites/app", "write-tok", `{"host":"app.example.com","unknown_field":true}`); res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", res.Code)
	}

	if res := doReq(t, srv, http.MethodPut, "/v1/sites/app", "write-tok", putBody+`{}`); res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for trailing JSON, got %d", res.Code)
	}

	bigBody := `{"host":"` + strings.Repeat("a", maxBodyBytes+100) + `"}`
	if res := doReq(t, srv, http.MethodPut, "/v1/sites/app", "write-tok", bigBody); res.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >1MB body, got %d", res.Code)
	}

	if res := doReq(t, srv, http.MethodPut, "/v1/sites/app", "write-tok", putBody); res.Code != http.StatusOK {
		t.Fatalf("PUT /v1/sites/app = %d: %s", res.Code, res.Body.String())
	}

	if res := doReq(t, srv, http.MethodGet, "/v1/sites/app", "read-tok", ""); res.Code != http.StatusOK {
		t.Fatalf("GET /v1/sites/app = %d", res.Code)
	}
	if res := doReq(t, srv, http.MethodGet, "/v1/sites/missing", "read-tok", ""); res.Code != http.StatusNotFound {
		t.Fatalf("GET /v1/sites/missing = %d", res.Code)
	}

	res := doReq(t, srv, http.MethodGet, "/v1/system", "read-tok", "")
	if res.Code != http.StatusOK {
		t.Fatalf("GET /v1/system = %d", res.Code)
	}
	var rev domain.ResourceReview
	if err := json.Unmarshal(res.Body.Bytes(), &rev); err != nil {
		t.Fatalf("decode /v1/system: %v", err)
	}
	if rev.Status != "ok" || rev.Snapshot.MemorySource != "cgroup_v2" {
		t.Fatalf("unexpected system review: %+v", rev)
	}

	if res := doReq(t, srv, http.MethodPost, "/v1/apply", "write-tok", `{"sites":[{"id":"s1","host":"a.com","upstreams":["http://10.0.0.1:80"],"tls":"off"},{"id":"s1","host":"b.com","upstreams":["http://10.0.0.2:80"],"tls":"off"}]}`); res.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for duplicate id in apply, got %d", res.Code)
	}

	if res := doReq(t, srv, http.MethodPost, "/v1/apply", "write-tok", ""); res.Code != http.StatusOK {
		t.Fatalf("POST /v1/apply empty = %d: %s", res.Code, res.Body.String())
	}

	sites.putErr = domain.ErrPolicyViolation
	if res := doReq(t, srv, http.MethodPut, "/v1/sites/app", "write-tok", putBody); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for policy violation, got %d", res.Code)
	}
	sites.putErr = domain.ErrProxyLoad
	if res := doReq(t, srv, http.MethodPut, "/v1/sites/app", "write-tok", putBody); res.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for proxy load error, got %d", res.Code)
	}
	sites.putErr = nil

	if res := doReq(t, srv, http.MethodDelete, "/v1/sites/app", "write-tok", ""); res.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/sites/app = %d", res.Code)
	}
}

func TestRateLimiting(t *testing.T) {
	srv, _, _ := newTestHTTPServer(t, RateLimitConfig{
		PerIPRPS:    1,
		PerIPBurst:  2,
		PerKeyRPS:   100,
		PerKeyBurst: 100,
	})
	if res := doReq(t, srv, http.MethodGet, "/healthz", "", ""); res.Code != http.StatusOK {
		t.Fatalf("req 1 = %d", res.Code)
	}
	if res := doReq(t, srv, http.MethodGet, "/healthz", "", ""); res.Code != http.StatusOK {
		t.Fatalf("req 2 = %d", res.Code)
	}
	if res := doReq(t, srv, http.MethodGet, "/healthz", "", ""); res.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on req 3, got %d", res.Code)
	}

	srv2, _, _ := newTestHTTPServer(t, RateLimitConfig{
		PerIPRPS:    100,
		PerIPBurst:  100,
		PerKeyRPS:   1,
		PerKeyBurst: 1,
	})
	if res := doReq(t, srv2, http.MethodGet, "/v1/sites", "read-tok", ""); res.Code != http.StatusOK {
		t.Fatalf("key req 1 = %d", res.Code)
	}
	if res := doReq(t, srv2, http.MethodGet, "/v1/sites", "read-tok", ""); res.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on key req 2, got %d", res.Code)
	}

	srv3, _, _ := newTestHTTPServer(t, RateLimitConfig{})
	for i := range 5 {
		if res := doReq(t, srv3, http.MethodGet, "/healthz", "", ""); res.Code != http.StatusOK {
			t.Fatalf("zero limits should disable limiting, req %d got %d", i+1, res.Code)
		}
	}
}

func TestServerGoroutineAndMemoryLeak(t *testing.T) {
	srv, _, _ := newTestHTTPServer(t, RateLimitConfig{})
	runtime.GC()
	baseG := runtime.NumGoroutine()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	for i := 0; i < 200; i++ {
		r := httptest.NewRequest(http.MethodGet, "/v1/system", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer read-tok")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("unexpected status %d", w.Code)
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

func TestPathPrefixAndHTMXUI(t *testing.T) {
	sites := newMockSiteService()
	keys := newMockKeyRepo()
	keys.addKey("read-tok", "reader", []domain.Scope{domain.ScopeRead}, false, false)
	keys.addKey("write-tok", "writer", []domain.Scope{domain.ScopeWrite}, false, false)

	// Invalid prefix is rejected.
	if _, err := NewServer(Config{Sites: sites, Keys: keys, PathPrefix: "no-slash"}); err == nil {
		t.Fatal("expected error for invalid path prefix")
	}

	// UI disabled returns 404.
	srvNoUI, err := NewServer(Config{
		Sites:      sites,
		Keys:       keys,
		PathPrefix: "/kekkai",
		UIEnabled:  false,
		RateLimits: RateLimitConfig{PerIPRPS: 1000, PerIPBurst: 1000, PerKeyRPS: 1000, PerKeyBurst: 1000},
	})
	if err != nil {
		t.Fatalf("NewServer(no UI): %v", err)
	}
	if res := doReq(t, srvNoUI, http.MethodGet, "/kekkai/healthz", "", ""); res.Code != http.StatusOK {
		t.Fatalf("GET /kekkai/healthz = %d", res.Code)
	}
	if res := doReq(t, srvNoUI, http.MethodGet, "/healthz", "", ""); res.Code != http.StatusNotFound {
		t.Fatalf("expected 404 at root /healthz with prefix, got %d", res.Code)
	}
	if res := doReq(t, srvNoUI, http.MethodGet, "/kekkai-other/healthz", "", ""); res.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for boundary mismatch, got %d", res.Code)
	}
	if res := doReq(t, srvNoUI, http.MethodGet, "/kekkai/ui/", "", ""); res.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /kekkai/ui/ when UI disabled, got %d", res.Code)
	}

	// UI enabled under /kekkai.
	srv, err := NewServer(Config{
		Sites:      sites,
		Keys:       keys,
		PathPrefix: "/kekkai/",
		UIEnabled:  true,
		RateLimits: RateLimitConfig{PerIPRPS: 1000, PerIPBurst: 1000, PerKeyRPS: 1000, PerKeyBurst: 1000},
	})
	if err != nil {
		t.Fatalf("NewServer(UI): %v", err)
	}

	// Redirects.
	for _, p := range []string{"/kekkai", "/kekkai/", "/kekkai/ui"} {
		res := doReq(t, srv, http.MethodGet, p, "", "")
		if res.Code != http.StatusFound || res.Header().Get("Location") != "/kekkai/ui/" {
			t.Fatalf("GET %s = %d Location=%q", p, res.Code, res.Header().Get("Location"))
		}
	}

	// Assets served locally.
	jsRes := doReq(t, srv, http.MethodGet, "/kekkai/ui/assets/htmx.min.js", "", "")
	if jsRes.Code != http.StatusOK || !strings.Contains(jsRes.Header().Get("Content-Type"), "javascript") || jsRes.Body.Len() < 1000 {
		t.Fatalf("htmx.min.js unexpected response: code=%d ct=%q len=%d", jsRes.Code, jsRes.Header().Get("Content-Type"), jsRes.Body.Len())
	}
	cssRes := doReq(t, srv, http.MethodGet, "/kekkai/ui/assets/style.css", "", "")
	if cssRes.Code != http.StatusOK || !strings.Contains(cssRes.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("style.css unexpected response: code=%d ct=%q", cssRes.Code, cssRes.Header().Get("Content-Type"))
	}

	// Unauthenticated partial returns HX-Redirect on HTMX request.
	hxReq := httptest.NewRequest(http.MethodGet, "/kekkai/ui/partials/sites", nil)
	hxReq.RemoteAddr = "127.0.0.1:54321"
	hxReq.Header.Set("HX-Request", "true")
	hxW := httptest.NewRecorder()
	srv.ServeHTTP(hxW, hxReq)
	if hxW.Code != http.StatusUnauthorized || hxW.Header().Get("HX-Redirect") != "/kekkai/ui/login" {
		t.Fatalf("expected 401 + HX-Redirect, got %d %q", hxW.Code, hxW.Header().Get("HX-Redirect"))
	}

	// Invalid login.
	badLogin := httptest.NewRequest(http.MethodPost, "/kekkai/ui/login", strings.NewReader("api_key=nope"))
	badLogin.RemoteAddr = "127.0.0.1:54321"
	badLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badW := httptest.NewRecorder()
	srv.ServeHTTP(badW, badLogin)
	if badW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad login, got %d", badW.Code)
	}

	// Helper to login and get cookie.
	login := func(tok string) *http.Cookie {
		req := httptest.NewRequest(http.MethodPost, "/kekkai/ui/login", strings.NewReader("api_key="+tok))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusFound {
			t.Fatalf("login(%s) = %d", tok, w.Code)
		}
		cs := w.Result().Cookies()
		if len(cs) != 1 || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteStrictMode || cs[0].Path != "/kekkai/ui" {
			t.Fatalf("unexpected cookie: %+v", cs)
		}
		return cs[0]
	}

	// Read-only key cannot mutate.
	readCookie := login("read-tok")
	readPost := httptest.NewRequest(http.MethodPost, "/kekkai/ui/sites", strings.NewReader("id=s1&host=a.com&upstreams=10.0.0.1:80&tls=off"))
	readPost.RemoteAddr = "127.0.0.1:54321"
	readPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	readPost.AddCookie(readCookie)
	readW := httptest.NewRecorder()
	srv.ServeHTTP(readW, readPost)
	if readW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only UI POST, got %d", readW.Code)
	}

	// Write key can view, save site, save stream, apply, delete, and logout.
	writeCookie := login("write-tok")
	doUI := func(method, path, body string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.RemoteAddr = "127.0.0.1:54321"
		r.AddCookie(writeCookie)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}

	idx := doUI(http.MethodGet, "/kekkai/ui/", "")
	if idx.Code != http.StatusOK || !strings.Contains(idx.Body.String(), "/kekkai/ui/assets/htmx.min.js") {
		t.Fatalf("GET /kekkai/ui/ unexpected: %d", idx.Code)
	}
	sites.mu.Lock()
	sites.sites["app1"] = domain.Site{
		ID:        "app1",
		Host:      "old.example.com",
		Protocol:  domain.ProtocolHTTP,
		Upstreams: []string{"10.0.0.10:8080"},
		TLS:       domain.TLSOff,
		RateLimit: &domain.RateLimitConfig{Zones: []domain.RateLimitZone{{Name: "keep", Mode: domain.KeyModePerIP, RequestsPerSecond: 5, Burst: 5}}},
	}
	sites.mu.Unlock()
	if res := doUI(http.MethodPost, "/kekkai/ui/sites", "id=app1&host=app1.example.com&protocol=http&upstreams=10.0.0.10:8080&tls=auto"); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "app1.example.com") {
		t.Fatalf("POST site failed: %d %s", res.Code, res.Body.String())
	}
	sites.mu.Lock()
	saved := sites.sites["app1"]
	sites.mu.Unlock()
	if saved.RateLimit == nil || len(saved.RateLimit.Zones) != 1 || saved.RateLimit.Zones[0].Name != "keep" {
		t.Fatalf("UI save dropped advanced site config: %+v", saved)
	}
	if res := doUI(http.MethodPost, "/kekkai/ui/streams", "id=pg&protocol=tcp&listen_port=15432&upstreams=10.0.0.20:5432"); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "15432") {
		t.Fatalf("POST stream failed: %d %s", res.Code, res.Body.String())
	}
	if res := doUI(http.MethodPost, "/kekkai/ui/apply", ""); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "re-applied") {
		t.Fatalf("POST apply failed: %d %s", res.Code, res.Body.String())
	}
	if res := doUI(http.MethodDelete, "/kekkai/ui/sites/app1", ""); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Deleted site") {
		t.Fatalf("DELETE site failed: %d %s", res.Code, res.Body.String())
	}
	if res := doUI(http.MethodDelete, "/kekkai/ui/streams/pg", ""); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Deleted stream") {
		t.Fatalf("DELETE stream failed: %d %s", res.Code, res.Body.String())
	}
	if res := doUI(http.MethodPost, "/kekkai/ui/logout", ""); res.Code != http.StatusFound {
		t.Fatalf("POST logout = %d", res.Code)
	}
	if res := doUI(http.MethodGet, "/kekkai/ui/partials/sites", ""); res.Code != http.StatusFound {
		t.Fatalf("expected redirect after logout, got %d", res.Code)
	}
}

func BenchmarkHealthz(b *testing.B) {
	sites := newMockSiteService()
	keys := newMockKeyRepo()
	srv, err := NewServer(Config{
		Sites:      sites,
		Keys:       keys,
		RateLimits: RateLimitConfig{PerIPRPS: 1e9, PerIPBurst: 1e9, PerKeyRPS: 1e9, PerKeyBurst: 1e9},
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
	}
}

func BenchmarkPutSite(b *testing.B) {
	sites := newMockSiteService()
	keys := newMockKeyRepo()
	keys.addKey("write-tok", "writer", []domain.Scope{domain.ScopeWrite}, false, false)
	srv, err := NewServer(Config{
		Sites:      sites,
		Keys:       keys,
		RateLimits: RateLimitConfig{PerIPRPS: 1e9, PerIPBurst: 1e9, PerKeyRPS: 1e9, PerKeyBurst: 1e9},
	})
	if err != nil {
		b.Fatal(err)
	}
	body := `{"host":"app.example.com","upstreams":["http://10.0.0.2:8080"],"tls":"auto"}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/v1/sites/app-%d", i%16), strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer write-tok")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			b.Fatalf("status %d", w.Code)
		}
	}
}
