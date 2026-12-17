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
	HTTP *httpApp `json:"http"`
	TLS  *tlsApp  `json:"tls,omitempty"`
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
	Metrics *httpMetrics           `json:"metrics,omitempty"`
	Servers map[string]*httpServer `json:"servers"`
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
	Handler   string        `json:"handler"`
	Upstreams []upstreamCfg `json:"upstreams"`
}

type upstreamCfg struct {
	Dial string `json:"dial"`
}

func (c *Compiler) Compile(st domain.State) ([]byte, string, error) {
	var httpRoutes []routeConfig
	var httpsRoutes []routeConfig

	for _, site := range st.SortedSites() {
		var handles []any

		if site.CookieGate != nil && site.CookieGate.Enabled {
			handles = append(handles, cookieGateHandler{
				Handler:      "kekkai_cookie_gate",
				SiteID:       site.ID,
				RuntimeID:    c.opts.RuntimeID,
				CookieName:   site.CookieGate.CookieName,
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
		handles = append(handles, reverseProxyCfg{
			Handler:   "reverse_proxy",
			Upstreams: upstreams,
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

	cfg := caddyConfig{
		Admin: &adminConfig{Disabled: true},
		Apps: &appsConfig{
			HTTP: &httpApp{
				Metrics: httpMet,
				Servers: servers,
			},
			TLS: tlsCfg,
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
