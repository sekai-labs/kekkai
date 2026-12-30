package docker

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type containerSummary struct {
	ID              string            `json:"Id"`
	Names           []string          `json:"Names"`
	State           string            `json:"State"`
	Labels          map[string]string `json:"Labels"`
	Ports           []containerPort   `json:"Ports"`
	NetworkSettings networkSettings   `json:"NetworkSettings"`
}

type containerPort struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

type networkSettings struct {
	Networks map[string]networkEndpoint `json:"Networks"`
}

type networkEndpoint struct {
	IPAddress string `json:"IPAddress"`
}

func mapContainerToSite(c containerSummary, prefix, defaultNetwork, defaultTLS string) (domain.Site, bool) {
	if len(c.Labels) == 0 {
		return domain.Site{}, false
	}
	if !parseBoolLabel(c.Labels[prefix+"enable"]) {
		return domain.Site{}, false
	}
	host := strings.TrimSpace(c.Labels[prefix+"host"])
	if host == "" {
		return domain.Site{}, false
	}

	id := strings.TrimSpace(c.Labels[prefix+"id"])
	if id == "" {
		id = deriveContainerID(c)
	}
	if id == "" {
		return domain.Site{}, false
	}

	upstreams := resolveUpstreams(c, prefix, defaultNetwork)
	if len(upstreams) == 0 {
		return domain.Site{}, false
	}

	tlsRaw := strings.ToLower(strings.TrimSpace(c.Labels[prefix+"tls"]))
	if tlsRaw == "" {
		tlsRaw = strings.ToLower(strings.TrimSpace(defaultTLS))
		if tlsRaw == "" {
			tlsRaw = "auto"
		}
	}
	tlsMode := domain.TLSAuto
	switch tlsRaw {
	case "off", "false", "disabled":
		tlsMode = domain.TLSOff
	case "auto", "true", "enabled":
		tlsMode = domain.TLSAuto
	}

	site := domain.Site{
		ID:             id,
		Host:           host,
		Protocol:       domain.SiteProtocol(strings.ToLower(strings.TrimSpace(c.Labels[prefix+"protocol"]))),
		Upstreams:      upstreams,
		TLS:            tlsMode,
		Source:         domain.SourceDocker,
		CookieGate:     parseCookieGate(c.Labels, prefix+"cookie_gate."),
		RateLimit:      parseRateLimit(c.Labels, prefix+"rate_limit."),
		CircuitBreaker: parseCircuitBreaker(c.Labels, prefix+"circuit_breaker."),
	}
	return site, true
}

func deriveContainerID(c containerSummary) string {
	for _, name := range c.Names {
		trimmed := strings.TrimPrefix(strings.TrimSpace(name), "/")
		if trimmed != "" {
			return trimmed
		}
	}
	if len(c.ID) > 12 {
		return c.ID[:12]
	}
	return c.ID
}

func resolveUpstreams(c containerSummary, prefix, defaultNetwork string) []string {
	if raw := strings.TrimSpace(c.Labels[prefix+"upstream"]); raw != "" {
		return splitCSV(raw)
	}

	port := parseIntLabel(c.Labels[prefix+"port"], 0)
	if port <= 0 {
		port = pickContainerPort(c.Ports)
	}

	netName := strings.TrimSpace(c.Labels[prefix+"network"])
	if netName == "" {
		netName = defaultNetwork
	}

	ip := pickContainerIP(c.NetworkSettings.Networks, netName)
	if ip != "" && port > 0 {
		return []string{net.JoinHostPort(ip, strconv.Itoa(port))}
	}
	if ip != "" {
		return []string{ip}
	}
	for _, p := range c.Ports {
		if p.PublicPort > 0 {
			hostIP := p.IP
			if hostIP == "" || hostIP == "0.0.0.0" || hostIP == "::" {
				hostIP = "127.0.0.1"
			}
			return []string{net.JoinHostPort(hostIP, strconv.Itoa(p.PublicPort))}
		}
	}
	return nil
}

func pickContainerPort(ports []containerPort) int {
	for _, p := range ports {
		if p.PrivatePort > 0 && (p.Type == "" || p.Type == "tcp") {
			return p.PrivatePort
		}
	}
	return 80
}

func pickContainerIP(networks map[string]networkEndpoint, preferred string) string {
	if len(networks) == 0 {
		return ""
	}
	if preferred != "" {
		if ep, ok := networks[preferred]; ok && ep.IPAddress != "" {
			return ep.IPAddress
		}
	}
	names := make([]string, 0, len(networks))
	for name := range networks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if ip := networks[name].IPAddress; ip != "" {
			return ip
		}
	}
	return ""
}

func parseCookieGate(labels map[string]string, prefix string) *domain.CookieGateConfig {
	if !hasPrefix(labels, prefix) {
		return nil
	}
	cfg := &domain.CookieGateConfig{
		Enabled:      parseBoolLabel(labels[prefix+"enabled"]),
		CookieName:   strings.TrimSpace(labels[prefix+"cookie_name"]),
		Paths:        splitCSV(labels[prefix+"paths"]),
		ExcludePaths: splitCSV(labels[prefix+"exclude_paths"]),
		BindIP:       parseBoolLabel(labels[prefix+"bind_ip"]),
		RejectStatus: parseIntLabel(labels[prefix+"reject_status"], 0),
	}
	if !cfg.Enabled && cfg.CookieName == "" && len(cfg.Paths) == 0 && len(cfg.ExcludePaths) == 0 {
		return nil
	}
	return cfg
}

func parseRateLimit(labels map[string]string, prefix string) *domain.RateLimitConfig {
	if !hasPrefix(labels, prefix) {
		return nil
	}
	mode := domain.KeyMode(strings.TrimSpace(labels[prefix+"mode"]))
	rps := parseFloatLabel(labels[prefix+"rps"], 0)
	if rps == 0 {
		rps = parseFloatLabel(labels[prefix+"requests_per_second"], 0)
	}
	burst := parseIntLabel(labels[prefix+"burst"], 0)
	if mode == "" && rps == 0 && burst == 0 {
		return nil
	}
	if mode == "" {
		mode = domain.KeyModePerIP
	}
	zone := domain.RateLimitZone{
		Name:               strings.TrimSpace(labels[prefix+"name"]),
		Mode:               mode,
		RequestsPerSecond:  rps,
		Burst:              burst,
		HeaderName:         strings.TrimSpace(labels[prefix+"header_name"]),
		CookieName:         strings.TrimSpace(labels[prefix+"cookie_name"]),
		RequireValidCookie: parseBoolLabel(labels[prefix+"require_valid_cookie"]),
		SubnetPrefix:       parseIntLabel(labels[prefix+"subnet_prefix"], 0),
		Paths:              splitCSV(labels[prefix+"paths"]),
		Methods:            splitCSV(labels[prefix+"methods"]),
		UseForwardedIP:     parseBoolLabel(labels[prefix+"use_forwarded_ip"]),
	}
	ap := prefix + "adaptive."
	if hasPrefix(labels, ap) {
		zone.Adaptive = &domain.AdaptiveConfig{
			Enabled:     parseBoolLabel(labels[ap+"enabled"]),
			MinScale:    parseFloatLabel(labels[ap+"min_scale"], 0),
			CPUStart:    parseFloatLabel(labels[ap+"cpu_start"], 0),
			CPUMax:      parseFloatLabel(labels[ap+"cpu_max"], 0),
			MemStart:    parseFloatLabel(labels[ap+"mem_start"], 0),
			MemMax:      parseFloatLabel(labels[ap+"mem_max"], 0),
			MaxInflight: parseIntLabel(labels[ap+"max_inflight"], 0),
		}
	}
	return &domain.RateLimitConfig{
		Zones: []domain.RateLimitZone{zone},
	}
}

func parseCircuitBreaker(labels map[string]string, prefix string) *domain.CircuitBreakerConfig {
	if !hasPrefix(labels, prefix) {
		return nil
	}
	keyBy := domain.KeyMode(strings.TrimSpace(labels[prefix+"key_by"]))
	if keyBy == "" {
		keyBy = domain.KeyMode(strings.TrimSpace(labels[prefix+"mode"]))
	}
	codes := parseIntCSV(labels[prefix+"status_codes"])
	threshold := parseIntLabel(labels[prefix+"error_threshold"], 0)
	window := strings.TrimSpace(labels[prefix+"window"])
	blockDur := strings.TrimSpace(labels[prefix+"block_duration"])
	if keyBy == "" && len(codes) == 0 && threshold == 0 && window == "" && blockDur == "" {
		return nil
	}
	if keyBy == "" {
		keyBy = domain.KeyModeGlobal
	}
	zone := domain.CircuitBreakerZone{
		Name:               strings.TrimSpace(labels[prefix+"name"]),
		KeyBy:              keyBy,
		HeaderName:         strings.TrimSpace(labels[prefix+"header_name"]),
		CookieName:         strings.TrimSpace(labels[prefix+"cookie_name"]),
		RequireValidCookie: parseBoolLabel(labels[prefix+"require_valid_cookie"]),
		SubnetPrefix:       parseIntLabel(labels[prefix+"subnet_prefix"], 0),
		UseForwardedIP:     parseBoolLabel(labels[prefix+"use_forwarded_ip"]),
		StatusCodes:        codes,
		ErrorThreshold:     threshold,
		Window:             window,
		BlockDuration:      blockDur,
		HalfOpenProbes:     parseIntLabel(labels[prefix+"half_open_probes"], 0),
		BlockStatus:        parseIntLabel(labels[prefix+"block_status"], 0),
		Paths:              splitCSV(labels[prefix+"paths"]),
		Methods:            splitCSV(labels[prefix+"methods"]),
	}
	return &domain.CircuitBreakerConfig{
		Zones: []domain.CircuitBreakerZone{zone},
	}
}

func hasPrefix(labels map[string]string, prefix string) bool {
	for k := range labels {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func parseBoolLabel(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseIntLabel(v string, def int) int {
	v = strings.TrimSpace(v)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func parseFloatLabel(v string, def float64) float64 {
	v = strings.TrimSpace(v)
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return def
	}
	return f
}

func splitCSV(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseIntCSV(v string) []int {
	parts := splitCSV(v)
	if len(parts) == 0 {
		return nil
	}
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
