package httpapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type SiteService interface {
	ListSites() []domain.Site
	GetSite(id string) (domain.Site, error)
	PutSite(ctx context.Context, actor string, site domain.Site) (string, error)
	DeleteSite(ctx context.Context, actor, id string) (string, error)
	ApplySites(ctx context.Context, actor string, sites []domain.Site) (string, error)
	ListStreams() []domain.Stream
	GetStream(id string) (domain.Stream, error)
	PutStream(ctx context.Context, actor string, stream domain.Stream) (string, error)
	DeleteStream(ctx context.Context, actor, id string) (string, error)
	ReviewResources() domain.ResourceReview
}

type KeyRepo interface {
	GetByHash(hashHex string) (domain.KeyRecord, bool)
}

type AuditSink interface {
	Log(ev domain.AuditEvent) error
}

type MetricsSink interface {
	RecordRequest(method, route string, status int, d time.Duration)
	RecordRateLimitRejection(scope string)
}

type Config struct {
	Sites      SiteService
	Keys       KeyRepo
	Audit      AuditSink
	RateLimits RateLimitConfig
	Metrics    MetricsSink
	Logger     *slog.Logger
	PathPrefix string
	UIEnabled  bool
}

type Server struct {
	sites      SiteService
	keys       KeyRepo
	audit      AuditSink
	ipLimiter  *bucketPool
	keyLimiter *bucketPool
	metrics    MetricsSink
	logger     *slog.Logger
	pathPrefix string
	uiEnabled  bool
	uiSessions *uiSessionStore
	handler    http.Handler
}

func normalizePathPrefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "/" {
		return "", nil
	}
	if !strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("path_prefix must start with '/', got %q", raw)
	}
	if strings.ContainsAny(s, "?#\\ \t\r\n") {
		return "", fmt.Errorf("path_prefix contains invalid characters: %q", raw)
	}
	if strings.Contains(s, "//") {
		return "", fmt.Errorf("path_prefix must not contain empty segments ('//'): %q", raw)
	}
	s = strings.TrimRight(s, "/")
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("path_prefix must not contain path traversal segments: %q", raw)
		}
	}
	return s, nil
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.Sites == nil || cfg.Keys == nil {
		return nil, errors.New("httpapi.Config requires Sites and Keys")
	}

	prefix, err := normalizePathPrefix(cfg.PathPrefix)
	if err != nil {
		return nil, err
	}

	s := &Server{
		sites:      cfg.Sites,
		keys:       cfg.Keys,
		audit:      cfg.Audit,
		ipLimiter:  newBucketPool(cfg.RateLimits.PerIPRPS, cfg.RateLimits.PerIPBurst),
		keyLimiter: newBucketPool(cfg.RateLimits.PerKeyRPS, cfg.RateLimits.PerKeyBurst),
		metrics:    cfg.Metrics,
		logger:     defaultLogger(cfg.Logger),
		pathPrefix: prefix,
		uiEnabled:  cfg.UIEnabled,
	}
	if s.uiEnabled {
		s.uiSessions = newUISessionStore(12 * time.Hour)
	}

	mux := http.NewServeMux()
	p := s.pathPrefix
	mux.HandleFunc("GET "+p+"/healthz", s.handleHealthz)
	mux.HandleFunc("GET "+p+"/v1/sites", s.withAuth(domain.ScopeRead, s.handleListSites))
	mux.HandleFunc("GET "+p+"/v1/sites/{id}", s.withAuth(domain.ScopeRead, s.handleGetSite))
	mux.HandleFunc("PUT "+p+"/v1/sites/{id}", s.withAuth(domain.ScopeWrite, s.handlePutSite))
	mux.HandleFunc("DELETE "+p+"/v1/sites/{id}", s.withAuth(domain.ScopeWrite, s.handleDeleteSite))
	mux.HandleFunc("GET "+p+"/v1/streams", s.withAuth(domain.ScopeRead, s.handleListStreams))
	mux.HandleFunc("GET "+p+"/v1/streams/{id}", s.withAuth(domain.ScopeRead, s.handleGetStream))
	mux.HandleFunc("PUT "+p+"/v1/streams/{id}", s.withAuth(domain.ScopeWrite, s.handlePutStream))
	mux.HandleFunc("DELETE "+p+"/v1/streams/{id}", s.withAuth(domain.ScopeWrite, s.handleDeleteStream))
	mux.HandleFunc("POST "+p+"/v1/apply", s.withAuth(domain.ScopeWrite, s.handleApply))
	mux.HandleFunc("GET "+p+"/v1/system", s.withAuth(domain.ScopeRead, s.handleSystem))

	if s.uiEnabled {
		s.registerUIRoutes(mux)
	}

	s.handler = s.withLoggingAndRecover(s.withBodyLimit(s.withIPRateLimit(mux)))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) logAudit(ev domain.AuditEvent) {
	if s.audit != nil {
		_ = s.audit.Log(ev)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleSystem(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.sites.ReviewResources())
}

func (s *Server) handleListSites(w http.ResponseWriter, _ *http.Request) {
	sites := s.sites.ListSites()
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

func (s *Server) handleGetSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	site, err := s.sites.GetSite(id)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "site not found", "")
			return
		}
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, site)
}

func (s *Server) handlePutSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, _ := keyFromContext(r.Context())

	var site domain.Site
	if err := decodeStrictJSON(w, r, &site); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 1 MB limit", "")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body", err.Error())
		return
	}

	if site.ID == "" {
		site.ID = id
	} else if site.ID != id {
		writeError(w, http.StatusBadRequest, "id_mismatch", "body id does not match URL path id", "")
		return
	}

	hash, err := s.sites.PutSite(r.Context(), rec.Name, site)
	if err != nil {
		writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"site":        site,
		"config_hash": hash,
	})
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, _ := keyFromContext(r.Context())

	hash, err := s.sites.DeleteSite(r.Context(), rec.Name, id)
	if err != nil {
		writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":     id,
		"config_hash": hash,
	})
}

func (s *Server) handleListStreams(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"streams": s.sites.ListStreams()})
}

func (s *Server) handleGetStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	stream, err := s.sites.GetStream(id)
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stream)
}

func (s *Server) handlePutStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, _ := keyFromContext(r.Context())

	var stream domain.Stream
	if err := decodeStrictJSON(w, r, &stream); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 1 MB limit", "")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body", err.Error())
		return
	}

	if stream.ID == "" {
		stream.ID = id
	} else if stream.ID != id {
		writeError(w, http.StatusBadRequest, "id_mismatch", "body id does not match URL path id", "")
		return
	}
	if stream.Source == "" {
		stream.Source = domain.SourceAPI
	}

	hash, err := s.sites.PutStream(r.Context(), rec.Name, stream)
	if err != nil {
		writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"stream":      stream,
		"config_hash": hash,
	})
}

func (s *Server) handleDeleteStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, _ := keyFromContext(r.Context())

	hash, err := s.sites.DeleteStream(r.Context(), rec.Name, id)
	if err != nil {
		writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":     id,
		"config_hash": hash,
	})
}

type applyRequest struct {
	Sites []domain.Site `json:"sites"`
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	rec, _ := keyFromContext(r.Context())

	sites := s.sites.ListSites()
	if r.ContentLength != 0 {
		var req applyRequest
		if err := decodeStrictJSON(w, r, &req); err != nil {
			if !errors.Is(err, io.EOF) {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 1 MB limit", "")
					return
				}
				writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body", err.Error())
				return
			}
		} else {
			if req.Sites == nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "sites field is required when body is provided", "")
				return
			}
			seen := make(map[string]struct{}, len(req.Sites))
			for _, site := range req.Sites {
				if _, dup := seen[site.ID]; dup {
					writeError(w, http.StatusBadRequest, "duplicate_id", "duplicate site id in apply payload", site.ID)
					return
				}
				seen[site.ID] = struct{}{}
			}
			sites = req.Sites
		}
	}

	hash, err := s.sites.ApplySites(r.Context(), rec.Name, sites)
	if err != nil {
		writeServiceError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"sites":       s.sites.ListSites(),
		"config_hash": hash,
	})
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "site not found", "")
	case errors.Is(err, domain.ErrBadRequest):
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request", err.Error())
	case errors.Is(err, domain.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "resource conflict", err.Error())
	case errors.Is(err, domain.ErrPolicyViolation):
		writeError(w, http.StatusUnprocessableEntity, "policy_violation", "configuration rejected by policy", err.Error())
	case errors.Is(err, domain.ErrProxyLoad):
		writeError(w, http.StatusBadGateway, "caddy_load_failed", "Caddy rejected configuration; state rolled back", err.Error())
	case errors.Is(err, domain.ErrStatePersist):
		writeError(w, http.StatusInternalServerError, "state_persist_failed", "failed to persist state; Caddy rolled back", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error", err.Error())
	}
}
