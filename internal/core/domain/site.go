package domain

import "sort"

type TLSMode string

const (
	TLSAuto TLSMode = "auto"
	TLSOff  TLSMode = "off"
)

type SiteProtocol string

const (
	ProtocolHTTP  SiteProtocol = "http"
	ProtocolGRPC  SiteProtocol = "grpc"
	ProtocolGRPCS SiteProtocol = "grpcs"
)

type StreamProtocol string

const (
	StreamTCP            StreamProtocol = "tcp"
	StreamUDP            StreamProtocol = "udp"
	StreamTLSPassthrough StreamProtocol = "tls_passthrough"
)

type SiteSource string

const (
	SourceAPI    SiteSource = "api"
	SourceDocker SiteSource = "docker"
)

type KeyMode string

const (
	KeyModeOff         KeyMode = "off"
	KeyModePerIP       KeyMode = "per_ip"
	KeyModePerIPSubnet KeyMode = "per_ip_subnet"
	KeyModePerHeader   KeyMode = "per_header"
	KeyModePerCookie   KeyMode = "per_cookie"
	KeyModeGlobal      KeyMode = "global"
	KeyModeAdaptive    KeyMode = "adaptive"
)

type AdaptiveConfig struct {
	Enabled     bool    `json:"enabled"`
	MinScale    float64 `json:"min_scale,omitempty"`
	CPUStart    float64 `json:"cpu_start,omitempty"`
	CPUMax      float64 `json:"cpu_max,omitempty"`
	MemStart    float64 `json:"mem_start,omitempty"`
	MemMax      float64 `json:"mem_max,omitempty"`
	MaxInflight int     `json:"max_inflight,omitempty"`
}

type RateLimitZone struct {
	Name               string          `json:"name,omitempty"`
	Mode               KeyMode         `json:"mode"`
	RequestsPerSecond  float64         `json:"requests_per_second"`
	Burst              int             `json:"burst"`
	HeaderName         string          `json:"header_name,omitempty"`
	CookieName         string          `json:"cookie_name,omitempty"`
	RequireValidCookie bool            `json:"require_valid_cookie,omitempty"`
	SubnetPrefix       int             `json:"subnet_prefix,omitempty"`
	Paths              []string        `json:"paths,omitempty"`
	Methods            []string        `json:"methods,omitempty"`
	UseForwardedIP     bool            `json:"use_forwarded_ip,omitempty"`
	Adaptive           *AdaptiveConfig `json:"adaptive,omitempty"`
}

type RateLimitConfig struct {
	Zones []RateLimitZone `json:"zones,omitempty"`
}

type CircuitBreakerZone struct {
	Name               string   `json:"name,omitempty"`
	KeyBy              KeyMode  `json:"key_by"`
	HeaderName         string   `json:"header_name,omitempty"`
	CookieName         string   `json:"cookie_name,omitempty"`
	RequireValidCookie bool     `json:"require_valid_cookie,omitempty"`
	SubnetPrefix       int      `json:"subnet_prefix,omitempty"`
	UseForwardedIP     bool     `json:"use_forwarded_ip,omitempty"`
	StatusCodes        []int    `json:"status_codes"`
	ErrorThreshold     int      `json:"error_threshold"`
	Window             string   `json:"window"`
	BlockDuration      string   `json:"block_duration"`
	HalfOpenProbes     int      `json:"half_open_probes,omitempty"`
	BlockStatus        int      `json:"block_status,omitempty"`
	Paths              []string `json:"paths,omitempty"`
	Methods            []string `json:"methods,omitempty"`
}

type CircuitBreakerConfig struct {
	Zones []CircuitBreakerZone `json:"zones,omitempty"`
}

type CookieGateConfig struct {
	Enabled      bool     `json:"enabled"`
	CookieName   string   `json:"cookie_name,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	BindIP       bool     `json:"bind_ip,omitempty"`
	RejectStatus int      `json:"reject_status,omitempty"`
}

type Site struct {
	ID             string                `json:"id"`
	Host           string                `json:"host"`
	Protocol       SiteProtocol          `json:"protocol,omitempty"`
	Upstreams      []string              `json:"upstreams"`
	TLS            TLSMode               `json:"tls"`
	Source         SiteSource            `json:"source,omitempty"`
	CookieGate     *CookieGateConfig     `json:"cookie_gate,omitempty"`
	RateLimit      *RateLimitConfig      `json:"rate_limit,omitempty"`
	CircuitBreaker *CircuitBreakerConfig `json:"circuit_breaker,omitempty"`
}

func (s Site) EffectiveProtocol() SiteProtocol {
	if s.Protocol == "" {
		return ProtocolHTTP
	}
	return s.Protocol
}

type Stream struct {
	ID         string         `json:"id"`
	Protocol   StreamProtocol `json:"protocol"`
	ListenPort int            `json:"listen_port"`
	SNI        []string       `json:"sni,omitempty"`
	Upstreams  []string       `json:"upstreams"`
	Source     SiteSource     `json:"source,omitempty"`
}

func (s Stream) EffectiveSource() SiteSource {
	if s.Source == "" {
		return SourceAPI
	}
	return s.Source
}

func (s Stream) Clone() Stream {
	out := s
	if s.SNI != nil {
		out.SNI = make([]string, len(s.SNI))
		copy(out.SNI, s.SNI)
	}
	if s.Upstreams != nil {
		out.Upstreams = make([]string, len(s.Upstreams))
		copy(out.Upstreams, s.Upstreams)
	}
	return out
}

func (s Site) EffectiveSource() SiteSource {
	if s.Source == "" {
		return SourceAPI
	}
	return s.Source
}

func (s Site) Clone() Site {
	out := s
	if s.Upstreams != nil {
		out.Upstreams = make([]string, len(s.Upstreams))
		copy(out.Upstreams, s.Upstreams)
	}
	if s.CookieGate != nil {
		cg := *s.CookieGate
		cg.Paths = append([]string(nil), s.CookieGate.Paths...)
		cg.ExcludePaths = append([]string(nil), s.CookieGate.ExcludePaths...)
		out.CookieGate = &cg
	}
	if s.RateLimit != nil {
		rl := RateLimitConfig{
			Zones: make([]RateLimitZone, len(s.RateLimit.Zones)),
		}
		for i, z := range s.RateLimit.Zones {
			nz := z
			nz.Paths = append([]string(nil), z.Paths...)
			nz.Methods = append([]string(nil), z.Methods...)
			if z.Adaptive != nil {
				ad := *z.Adaptive
				nz.Adaptive = &ad
			}
			rl.Zones[i] = nz
		}
		out.RateLimit = &rl
	}
	if s.CircuitBreaker != nil {
		cb := CircuitBreakerConfig{
			Zones: make([]CircuitBreakerZone, len(s.CircuitBreaker.Zones)),
		}
		for i, z := range s.CircuitBreaker.Zones {
			nz := z
			nz.StatusCodes = append([]int(nil), z.StatusCodes...)
			nz.Paths = append([]string(nil), z.Paths...)
			nz.Methods = append([]string(nil), z.Methods...)
			cb.Zones[i] = nz
		}
		out.CircuitBreaker = &cb
	}
	return out
}

type State struct {
	Version int               `json:"version"`
	Sites   map[string]Site   `json:"sites"`
	Streams map[string]Stream `json:"streams,omitempty"`
}

func NewEmptyState() State {
	return State{
		Version: 1,
		Sites:   make(map[string]Site),
		Streams: make(map[string]Stream),
	}
}

func (s State) Clone() State {
	out := State{
		Version: s.Version,
		Sites:   make(map[string]Site, len(s.Sites)),
		Streams: make(map[string]Stream, len(s.Streams)),
	}
	for id, site := range s.Sites {
		out.Sites[id] = site.Clone()
	}
	for id, st := range s.Streams {
		out.Streams[id] = st.Clone()
	}
	return out
}

func (s State) SortedStreams() []Stream {
	ids := make([]string, 0, len(s.Streams))
	for id := range s.Streams {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Stream, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.Streams[id].Clone())
	}
	return out
}

func (s State) SortedSites() []Site {
	ids := make([]string, 0, len(s.Sites))
	for id := range s.Sites {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Site, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.Sites[id].Clone())
	}
	return out
}
