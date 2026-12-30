package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

const maxBodyBytes = 1 << 20

type contextKey int

const keyRecordCtxKey contextKey = 1

type RateLimitConfig struct {
	PerIPRPS    float64 `json:"per_ip_rps" yaml:"per_ip_rps"`
	PerIPBurst  int     `json:"per_ip_burst" yaml:"per_ip_burst"`
	PerKeyRPS   float64 `json:"per_key_rps" yaml:"per_key_rps"`
	PerKeyBurst int     `json:"per_key_burst" yaml:"per_key_burst"`
}

type bucketEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type bucketPool struct {
	mu       sync.Mutex
	rps      rate.Limit
	burst    int
	disabled bool
	entries  map[string]*bucketEntry
	now      func() time.Time
}

func newBucketPool(rps float64, burst int) *bucketPool {
	if rps <= 0 || burst <= 0 {
		return &bucketPool{
			disabled: true,
			now:      time.Now,
		}
	}
	return &bucketPool{
		rps:     rate.Limit(rps),
		burst:   burst,
		entries: make(map[string]*bucketEntry),
		now:     time.Now,
	}
}

func (p *bucketPool) allow(key string) bool {
	if p.disabled {
		return true
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.entries) > 10000 {
		cutoff := now.Add(-10 * time.Minute)
		for k, e := range p.entries {
			if e.lastSeen.Before(cutoff) {
				delete(p.entries, k)
			}
		}
	}

	e, ok := p.entries[key]
	if !ok {
		e = &bucketEntry{
			limiter: rate.NewLimiter(p.rps, p.burst),
		}
		p.entries[key] = e
	}
	e.lastSeen = now
	return e.limiter.Allow()
}

type APIError struct {
	Error   string `json:"error"`
	Code    string `json:"code"`
	Details string `json:"details,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg, details string) {
	writeJSON(w, status, APIError{
		Error:   msg,
		Code:    code,
		Details: details,
	})
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

func extractBearer(r *http.Request) (string, bool) {
	hdr := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(hdr) <= len(prefix) {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(hdr[:len(prefix)]), []byte(prefix)) != 1 {
		return "", false
	}
	tok := strings.TrimSpace(hdr[len(prefix):])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		if r.RemoteAddr == "" {
			return "unix"
		}
		return r.RemoteAddr
	}
	return host
}

func keyFromContext(ctx context.Context) (domain.KeyRecord, bool) {
	rec, ok := ctx.Value(keyRecordCtxKey).(domain.KeyRecord)
	return rec, ok
}

func (s *Server) withBodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withIPRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.ipLimiter.allow(clientIP(r)) {
			if s.metrics != nil {
				s.metrics.RecordRateLimitRejection("ip")
			}
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests", "")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withAuth(required domain.Scope, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := extractBearer(r)
		if !ok {
			s.logAudit(domain.AuditEvent{
				Action: "auth.fail",
				Result: "denied",
				Error:  "missing or malformed bearer token",
			})
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid authorization header", "")
			return
		}

		rec, ok := s.authenticateKey(tok)
		if !ok {
			s.logAudit(domain.AuditEvent{
				Action: "auth.fail",
				Result: "denied",
				Error:  "invalid, expired, or revoked key",
			})
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid API key", "")
			return
		}

		if !s.keyLimiter.allow(rec.Name) {
			if s.metrics != nil {
				s.metrics.RecordRateLimitRejection("key")
			}
			s.logAudit(domain.AuditEvent{
				KeyName: rec.Name,
				Action:  "rate_limit",
				Result:  "denied",
			})
			writeError(w, http.StatusTooManyRequests, "rate_limited", "API key rate limit exceeded", "")
			return
		}

		if !rec.HasScope(required) {
			s.logAudit(domain.AuditEvent{
				KeyName: rec.Name,
				Action:  "auth.forbidden",
				Result:  "denied",
				Error:   "insufficient scope: requires " + string(required),
			})
			writeError(w, http.StatusForbidden, "forbidden", "insufficient scope", "")
			return
		}

		ctx := context.WithValue(r.Context(), keyRecordCtxKey, rec)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (s *Server) withLoggingAndRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				s.logger.Error("panic recovered in control API", "panic", p, "path", r.URL.Path)
				writeError(rec, http.StatusInternalServerError, "internal_error", "internal server error", "")
			}
			duration := time.Since(start)
			routeLabel := r.Pattern
			if routeLabel == "" {
				routeLabel = "unmatched"
			}
			if s.metrics != nil {
				s.metrics.RecordRequest(r.Method, routeLabel, rec.status, duration)
			}
			s.logger.Info("control_api_request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", rec.status,
				"remote", clientIP(r),
				"duration_ms", duration.Milliseconds(),
			)
		}()
		next.ServeHTTP(rec, r)
	})
}

func (s *Server) authenticateKey(raw string) (domain.KeyRecord, bool) {
	sum := sha256.Sum256([]byte(raw))
	hashHex := hex.EncodeToString(sum[:])
	rec, ok := s.keys.GetByHash(hashHex)
	if !ok {
		return domain.KeyRecord{}, false
	}
	if subtle.ConstantTimeCompare([]byte(rec.HashHex), []byte(hashHex)) != 1 {
		return domain.KeyRecord{}, false
	}
	if !rec.IsActive(time.Now().UTC()) {
		return domain.KeyRecord{}, false
	}
	return rec, true
}

func defaultLogger(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}
