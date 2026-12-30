package caddy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type ACMEOptions struct {
	Provider            string
	Email               string
	CloudflareAPIToken  string
	CloudflareZoneToken string
}

type Options struct {
	HTTPPort      int
	HTTPSPort     int
	EnableMetrics bool
	RuntimeID     string
	CookieName    string
	ACME          ACMEOptions
}

type Compiler struct {
	opts Options
}

func NewCompiler(opts Options) *Compiler {
	if opts.HTTPPort <= 0 {
		opts.HTTPPort = 80
	}
	if opts.HTTPSPort <= 0 {
		opts.HTTPSPort = 443
	}
	return &Compiler{opts: opts}
}

type caddyConfig struct {
	Admin *adminConfig `json:"admin"`
	Apps  *appsConfig  `json:"apps"`
}

type adminConfig struct {
	Disabled bool `json:"disabled"`
}

type appsConfig struct {
	HTTP   *httpApp   `json:"http"`
	TLS    *tlsApp    `json:"tls,omitempty"`
	Layer4 *layer4App `json:"layer4,omitempty"`
}

type layer4App struct {
	Servers map[string]*layer4Server `json:"servers"`
}

type layer4Server struct {
	Listen []string      `json:"listen"`
	Routes []layer4Route `json:"routes"`
}

type layer4Route struct {
	Match  []layer4Match  `json:"match,omitempty"`
	Handle []layer4Handle `json:"handle"`
}

type layer4Match struct {
	TLS *layer4TLSMatch `json:"tls,omitempty"`
}

type layer4TLSMatch struct {
	SNI []string `json:"sni,omitempty"`
}

type layer4Handle struct {
	Handler   string           `json:"handler"`
	Upstreams []layer4Upstream `json:"upstreams,omitempty"`
}

type layer4Upstream struct {
	Dial []string `json:"dial"`
}

type tlsApp struct {
	Automation *tlsAutomation `json:"automation,omitempty"`
}

type tlsAutomation struct {
	Policies []tlsPolicy `json:"policies,omitempty"`
}

type tlsPolicy struct {
	Issuers []tlsIssuer `json:"issuers,omitempty"`
}

type tlsIssuer struct {
	Module     string         `json:"module"`
	Email      string         `json:"email,omitempty"`
	Challenges *tlsChallenges `json:"challenges,omitempty"`
}

type tlsChallenges struct {
	DNS *tlsDNSChallenge `json:"dns,omitempty"`
}

type tlsDNSChallenge struct {
	Provider *cloudflareDNSProvider `json:"provider,omitempty"`
}

type cloudflareDNSProvider struct {
	Name      string `json:"name"`
	APIToken  string `json:"api_token"`
	ZoneToken string `json:"zone_token,omitempty"`
}

type httpApp struct {
	HTTPPort int                    `json:"http_port,omitempty"`
	Metrics  *httpMetrics           `json:"metrics,omitempty"`
	Servers  map[string]*httpServer `json:"servers"`
}

type httpMetrics struct {
	PerHost              bool `json:"per_host,omitempty"`
	ObserveCatchallHosts bool `json:"observe_catchall_hosts,omitempty"`
}

type httpServer struct {
	Listen        []string       `json:"listen"`
	Routes        []routeConfig  `json:"routes"`
	AutomaticHTTP *autoHTTPSConf `json:"automatic_https,omitempty"`
}

type autoHTTPSConf struct {
	Disable bool `json:"disable,omitempty"`
}

type routeConfig struct {
	ID       string        `json:"@id"`
	Match    []matchConfig `json:"match"`
	Handle   []any         `json:"handle"`
	Terminal bool          `json:"terminal"`
}

type matchConfig struct {
	Host []string `json:"host"`
}

type cookieGateHandler struct {
	Handler      string   `json:"handler"`
	SiteID       string   `json:"site_id"`
	RuntimeID    string   `json:"runtime_id,omitempty"`
	CookieName   string   `json:"cookie_name,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
	BindIP       bool     `json:"bind_ip,omitempty"`
	RejectStatus int      `json:"reject_status,omitempty"`
}

type rateLimitHandler struct {
	Handler   string                 `json:"handler"`
	SiteID    string                 `json:"site_id"`
	RuntimeID string                 `json:"runtime_id,omitempty"`
	Zones     []domain.RateLimitZone `json:"zones"`
}

type circuitBreakerHandler struct {
	Handler   string                      `json:"handler"`
	SiteID    string                      `json:"site_id"`
	RuntimeID string                      `json:"runtime_id,omitempty"`
	Zones     []domain.CircuitBreakerZone `json:"zones"`
}

type reverseProxyCfg struct {
	Handler   string            `json:"handler"`
	Upstreams []upstreamCfg     `json:"upstreams"`
	Transport *httpTransportCfg `json:"transport,omitempty"`
}

type httpTransportCfg struct {
	Protocol string       `json:"protocol"`
	Versions []string     `json:"versions,omitempty"`
	TLS      *emptyTLSObj `json:"tls,omitempty"`
}

type emptyTLSObj struct{}

type upstreamCfg struct {
	Dial string `json:"dial"`
}

func (c *Compiler) Compile(st domain.State) ([]byte, string, error) {
	var httpRoutes []routeConfig
	var httpsRoutes []routeConfig

	for _, site := range st.SortedSites() {
		var handles []any

		if site.CookieGate != nil && site.CookieGate.Enabled {
			cookieName := site.CookieGate.CookieName
			if cookieName == "" {
				cookieName = c.opts.CookieName
			}
			handles = append(handles, cookieGateHandler{
				Handler:      "kekkai_cookie_gate",
				SiteID:       site.ID,
				RuntimeID:    c.opts.RuntimeID,
				CookieName:   cookieName,
				Paths:        site.CookieGate.Paths,
				ExcludePaths: site.CookieGate.ExcludePaths,
				BindIP:       site.CookieGate.BindIP,
				RejectStatus: site.CookieGate.RejectStatus,
			})
		}

		if site.RateLimit != nil && len(site.RateLimit.Zones) > 0 {
			handles = append(handles, rateLimitHandler{
				Handler:   "kekkai_rate_limit",
				SiteID:    site.ID,
				RuntimeID: c.opts.RuntimeID,
				Zones:     site.RateLimit.Zones,
			})
		}

		if site.CircuitBreaker != nil && len(site.CircuitBreaker.Zones) > 0 {
			handles = append(handles, circuitBreakerHandler{
				Handler:   "kekkai_circuit_breaker",
				SiteID:    site.ID,
				RuntimeID: c.opts.RuntimeID,
				Zones:     site.CircuitBreaker.Zones,
			})
		}

		upstreams := make([]upstreamCfg, 0, len(site.Upstreams))
		for _, u := range site.Upstreams {
			upstreams = append(upstreams, upstreamCfg{Dial: u})
		}
		var transport *httpTransportCfg
		switch site.EffectiveProtocol() {
		case domain.ProtocolGRPC:
			transport = &httpTransportCfg{
				Protocol: "http",
				Versions: []string{"h2c", "2"},
			}
		case domain.ProtocolGRPCS:
			transport = &httpTransportCfg{
				Protocol: "http",
				Versions: []string{"2"},
				TLS:      &emptyTLSObj{},
			}
		}

		handles = append(handles, reverseProxyCfg{
			Handler:   "reverse_proxy",
			Upstreams: upstreams,
			Transport: transport,
		})

		route := routeConfig{
			ID:       "kekkai_site_" + site.ID,
			Match:    []matchConfig{{Host: []string{site.Host}}},
			Handle:   handles,
			Terminal: true,
		}

		switch site.TLS {
		case domain.TLSOff:
			httpRoutes = append(httpRoutes, route)
		case domain.TLSAuto:
			httpsRoutes = append(httpsRoutes, route)
		default:
			return nil, "", fmt.Errorf("unsupported tls mode %q on site %q", site.TLS, site.ID)
		}
	}

	servers := make(map[string]*httpServer)
	if len(httpRoutes) > 0 {
		servers["srv_http"] = &httpServer{
			Listen:        []string{fmt.Sprintf(":%d", c.opts.HTTPPort)},
			Routes:        httpRoutes,
			AutomaticHTTP: &autoHTTPSConf{Disable: true},
		}
	}
	if len(httpsRoutes) > 0 {
		servers["srv_https"] = &httpServer{
			Listen: []string{fmt.Sprintf(":%d", c.opts.HTTPSPort)},
			Routes: httpsRoutes,
		}
	}

	var httpMet *httpMetrics
	if c.opts.EnableMetrics {
		httpMet = &httpMetrics{
			PerHost:              true,
			ObserveCatchallHosts: false,
		}
	}

	var tlsCfg *tlsApp
	if c.opts.ACME.Provider == "cloudflare" && len(httpsRoutes) > 0 {
		tlsCfg = &tlsApp{
			Automation: &tlsAutomation{
				Policies: []tlsPolicy{
					{
						Issuers: []tlsIssuer{
							{
								Module: "acme",
								Email:  c.opts.ACME.Email,
								Challenges: &tlsChallenges{
									DNS: &tlsDNSChallenge{
										Provider: &cloudflareDNSProvider{
											Name:      "cloudflare",
											APIToken:  c.opts.ACME.CloudflareAPIToken,
											ZoneToken: c.opts.ACME.CloudflareZoneToken,
										},
									},
								},
							},
						},
					},
				},
			},
		}
	}

	var l4App *layer4App
	if len(st.Streams) > 0 {
		l4Servers := make(map[string]*layer4Server)
		for _, stream := range st.SortedStreams() {
			protoPrefix := ""
			srvKey := fmt.Sprintf("srv_l4_tcp_%d", stream.ListenPort)
			if stream.Protocol == domain.StreamUDP {
				protoPrefix = "udp/"
				srvKey = fmt.Sprintf("srv_l4_udp_%d", stream.ListenPort)
			}
			srv, exists := l4Servers[srvKey]
			if !exists {
				srv = &layer4Server{
					Listen: []string{fmt.Sprintf("%s:%d", protoPrefix, stream.ListenPort)},
				}
				l4Servers[srvKey] = srv
			}
			dialAddrs := stream.Upstreams
			if stream.Protocol == domain.StreamUDP {
				dialAddrs = make([]string, len(stream.Upstreams))
				for i, upstream := range stream.Upstreams {
					dialAddrs[i] = "udp/" + upstream
				}
			}
			route := layer4Route{
				Handle: []layer4Handle{{
					Handler:   "proxy",
					Upstreams: []layer4Upstream{{Dial: dialAddrs}},
				}},
			}
			if stream.Protocol == domain.StreamTLSPassthrough && len(stream.SNI) > 0 {
				route.Match = []layer4Match{{
					TLS: &layer4TLSMatch{SNI: stream.SNI},
				}}
			}
			srv.Routes = append(srv.Routes, route)
		}
		l4App = &layer4App{Servers: l4Servers}
	}

	cfg := caddyConfig{
		Admin: &adminConfig{Disabled: true},
		Apps: &appsConfig{
			HTTP: &httpApp{
				HTTPPort: c.opts.HTTPPort,
				Metrics:  httpMet,
				Servers:  servers,
			},
			TLS:    tlsCfg,
			Layer4: l4App,
		},
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("marshal caddy config: %w", err)
	}
	raw = append(raw, '\n')

	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}
