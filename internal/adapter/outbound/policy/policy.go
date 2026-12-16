package policy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

const DefaultMaxSites = 256

var (
	idRegex     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	labelRegex  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

type Config struct {
	MaxSites                int
	AllowPrivateUpstreams   bool
	AllowLoopbackUpstreams  bool
	AllowLinkLocalUpstreams bool
	AllowContainerIPs       bool
	ResolveUpstreamDNS      bool
	CookieSecretConfigured  bool
	LookupIP                func(ctx context.Context, network, host string) ([]net.IP, error)
}

type Validator struct {
	cfg Config
}

func NewValidator(cfg Config) *Validator {
	if cfg.MaxSites <= 0 {
		cfg.MaxSites = DefaultMaxSites
	}
	if cfg.LookupIP == nil {
		cfg.LookupIP = net.DefaultResolver.LookupIP
	}
	return &Validator{cfg: cfg}
}

func (v *Validator) ValidateState(st domain.State) error {
	if len(st.Sites) > v.cfg.MaxSites {
		return fmt.Errorf("%w: site limit exceeded: %d > %d", domain.ErrPolicyViolation, len(st.Sites), v.cfg.MaxSites)
	}

	seenHosts := make(map[string]string, len(st.Sites))
	for _, site := range st.SortedSites() {
		if err := v.ValidateSite(site); err != nil {
			return fmt.Errorf("site %q: %w", site.ID, err)
		}
		hostKey := strings.ToLower(site.Host)
		if prevID, exists := seenHosts[hostKey]; exists && prevID != site.ID {
			return fmt.Errorf("%w: duplicate host %q used by sites %q and %q", domain.ErrPolicyViolation, site.Host, prevID, site.ID)
		}
		seenHosts[hostKey] = site.ID
	}
	return nil
}

func (v *Validator) ValidateSite(site domain.Site) error {
	if !idRegex.MatchString(site.ID) {
		return fmt.Errorf("%w: invalid site id: must be 1-64 chars [a-zA-Z0-9._-] starting with alphanumeric", domain.ErrPolicyViolation)
	}
	if err := ValidateHostname(site.Host); err != nil {
		return fmt.Errorf("%w: invalid host: %w", domain.ErrPolicyViolation, err)
	}
	switch site.TLS {
	case domain.TLSAuto, domain.TLSOff:
	default:
		return fmt.Errorf("%w: invalid tls mode %q (must be \"auto\" or \"off\")", domain.ErrPolicyViolation, site.TLS)
	}
	if len(site.Upstreams) == 0 {
		return fmt.Errorf("%w: at least one upstream is required", domain.ErrPolicyViolation)
	}

	allowPrivate := v.cfg.AllowPrivateUpstreams || (site.EffectiveSource() == domain.SourceDocker && v.cfg.AllowContainerIPs)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, u := range site.Upstreams {
		if err := v.validateUpstream(ctx, u, allowPrivate); err != nil {
			return fmt.Errorf("%w: invalid upstream %q: %w", domain.ErrPolicyViolation, u, err)
		}
	}

	if err := v.validateCookieGate(site.CookieGate); err != nil {
		return fmt.Errorf("%w: %w", domain.ErrPolicyViolation, err)
	}
	if err := v.validateRateLimit(site.RateLimit); err != nil {
		return fmt.Errorf("%w: %w", domain.ErrPolicyViolation, err)
	}
	if err := v.validateCircuitBreaker(site.CircuitBreaker); err != nil {
		return fmt.Errorf("%w: %w", domain.ErrPolicyViolation, err)
	}

	return nil
}

func (v *Validator) validateCookieGate(cg *domain.CookieGateConfig) error {
	if cg == nil || !cg.Enabled {
		return nil
	}
	if !v.cfg.CookieSecretConfigured {
		return errors.New("cookie_gate enabled but cookie secret is not configured")
	}
	if cg.RejectStatus != 0 && (cg.RejectStatus < 100 || cg.RejectStatus > 599) {
		return fmt.Errorf("invalid cookie_gate reject_status %d", cg.RejectStatus)
	}
	return nil
}

func (v *Validator) validateRateLimit(rl *domain.RateLimitConfig) error {
	if rl == nil {
		return nil
	}
	for i, z := range rl.Zones {
		if err := validateKeyMode(z.Mode, z.HeaderName, z.CookieName, z.SubnetPrefix); err != nil {
			return fmt.Errorf("rate_limit.zones[%d]: %w", i, err)
		}
		if z.RequireValidCookie && !v.cfg.CookieSecretConfigured {
			return fmt.Errorf("rate_limit.zones[%d]: require_valid_cookie enabled but cookie secret is not configured", i)
		}
		if z.Mode == domain.KeyModeOff {
			if z.RequestsPerSecond < 0 || z.Burst < 0 {
				return fmt.Errorf("rate_limit.zones[%d]: requests_per_second and burst must be non-negative", i)
			}
		} else {
			if z.RequestsPerSecond <= 0 || z.Burst <= 0 {
				return fmt.Errorf("rate_limit.zones[%d]: requests_per_second and burst must be positive", i)
			}
		}
		if z.Adaptive != nil && z.Adaptive.Enabled {
			if z.Adaptive.MinScale < 0 || z.Adaptive.MinScale > 1 {
				return fmt.Errorf("rate_limit.zones[%d].adaptive: min_scale must be in [0, 1]", i)
			}
			if z.Adaptive.CPUStart < 0 || z.Adaptive.CPUStart > 1 || z.Adaptive.CPUMax < 0 || z.Adaptive.CPUMax > 1 {
				return fmt.Errorf("rate_limit.zones[%d].adaptive: cpu thresholds must be in [0, 1]", i)
			}
			if z.Adaptive.CPUStart > 0 && z.Adaptive.CPUMax > 0 && z.Adaptive.CPUStart > z.Adaptive.CPUMax {
				return fmt.Errorf("rate_limit.zones[%d].adaptive: cpu_start must not exceed cpu_max", i)
			}
			if z.Adaptive.MemStart < 0 || z.Adaptive.MemStart > 1 || z.Adaptive.MemMax < 0 || z.Adaptive.MemMax > 1 {
				return fmt.Errorf("rate_limit.zones[%d].adaptive: mem thresholds must be in [0, 1]", i)
			}
			if z.Adaptive.MemStart > 0 && z.Adaptive.MemMax > 0 && z.Adaptive.MemStart > z.Adaptive.MemMax {
				return fmt.Errorf("rate_limit.zones[%d].adaptive: mem_start must not exceed mem_max", i)
			}
			if z.Adaptive.MaxInflight < 0 {
				return fmt.Errorf("rate_limit.zones[%d].adaptive: max_inflight must be non-negative", i)
			}
		}
	}
	return nil
}

func (v *Validator) validateCircuitBreaker(cb *domain.CircuitBreakerConfig) error {
	if cb == nil {
		return nil
	}
	for i, z := range cb.Zones {
		if err := validateKeyMode(z.KeyBy, z.HeaderName, z.CookieName, z.SubnetPrefix); err != nil {
			return fmt.Errorf("circuit_breaker.zones[%d]: %w", i, err)
		}
		if z.RequireValidCookie && !v.cfg.CookieSecretConfigured {
			return fmt.Errorf("circuit_breaker.zones[%d]: require_valid_cookie enabled but cookie secret is not configured", i)
		}
		if len(z.StatusCodes) == 0 {
			return fmt.Errorf("circuit_breaker.zones[%d]: status_codes must not be empty", i)
		}
		for _, code := range z.StatusCodes {
			if code < 100 || code > 599 {
				return fmt.Errorf("circuit_breaker.zones[%d]: invalid status code %d", i, code)
			}
		}
		if z.ErrorThreshold <= 0 {
			return fmt.Errorf("circuit_breaker.zones[%d]: error_threshold must be positive", i)
		}
		wDur, err := time.ParseDuration(z.Window)
		if err != nil || wDur <= 0 {
			return fmt.Errorf("circuit_breaker.zones[%d]: window must be a positive duration", i)
		}
		bDur, err := time.ParseDuration(z.BlockDuration)
		if err != nil || bDur <= 0 {
			return fmt.Errorf("circuit_breaker.zones[%d]: block_duration must be a positive duration", i)
		}
		if z.HalfOpenProbes < 0 {
			return fmt.Errorf("circuit_breaker.zones[%d]: half_open_probes must be non-negative", i)
		}
		if z.BlockStatus != 0 && (z.BlockStatus < 100 || z.BlockStatus > 599) {
			return fmt.Errorf("circuit_breaker.zones[%d]: invalid block_status %d", i, z.BlockStatus)
		}
	}
	return nil
}

func validateKeyMode(mode domain.KeyMode, headerName, cookieName string, subnetPrefix int) error {
	switch mode {
	case domain.KeyModeOff, domain.KeyModePerIP, domain.KeyModeGlobal, domain.KeyModeAdaptive:
	case domain.KeyModePerIPSubnet:
		if subnetPrefix != 0 && (subnetPrefix < 1 || subnetPrefix > 128) {
			return fmt.Errorf("subnet_prefix must be 1..128, got %d", subnetPrefix)
		}
	case domain.KeyModePerHeader:
		if strings.TrimSpace(headerName) == "" {
			return errors.New("header_name is required for per_header mode")
		}
	case domain.KeyModePerCookie:
		if strings.TrimSpace(cookieName) == "" {
			return errors.New("cookie_name is required for per_cookie mode")
		}
	default:
		return fmt.Errorf("invalid key mode %q", mode)
	}
	return nil
}

func ValidateHostname(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("hostname length must be 1..253")
	}
	if strings.ContainsAny(host, " \t\r\n/:@?#") {
		return errors.New("hostname contains forbidden characters")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return errors.New("hostname must be a DNS name, not an IP literal")
	}

	checkHost := host
	if strings.HasPrefix(checkHost, "*.") {
		checkHost = checkHost[2:]
		if checkHost == "" {
			return errors.New("bare wildcard is not allowed")
		}
	}
	if strings.HasSuffix(checkHost, ".") {
		return errors.New("trailing dot is not allowed")
	}

	labels := strings.Split(checkHost, ".")
	for _, label := range labels {
		if !labelRegex.MatchString(label) {
			return fmt.Errorf("invalid DNS label %q", label)
		}
	}
	return nil
}

func (v *Validator) validateUpstream(ctx context.Context, upstream string, allowPrivate bool) error {
	if upstream == "" {
		return errors.New("upstream must not be empty")
	}
	if strings.Contains(upstream, "://") || strings.ContainsAny(upstream, "/?# \t\r\n") {
		return errors.New("upstream must be in host:port format without scheme or path")
	}

	host, portStr, err := net.SplitHostPort(upstream)
	if err != nil {
		return fmt.Errorf("must be host:port: %w", err)
	}
	if host == "" {
		return errors.New("upstream host must not be empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("upstream port must be 1..65535")
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		return v.checkAddr(addr, allowPrivate)
	}

	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		if !v.cfg.AllowLoopbackUpstreams {
			return errors.New("loopback hostname is not allowed")
		}
	}
	if strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		if !allowPrivate {
			return errors.New("internal/local hostname is not allowed")
		}
	}

	if v.cfg.ResolveUpstreamDNS {
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ips, err := v.cfg.LookupIP(resolveCtx, "ip", host)
		if err != nil {
			return fmt.Errorf("dns lookup failed: %w", err)
		}
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if err := v.checkAddr(addr, allowPrivate); err != nil {
				return fmt.Errorf("resolved IP %s blocked: %w", addr, err)
			}
		}
	}
	return nil
}

func (v *Validator) checkAddr(addr netip.Addr, allowPrivate bool) error {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return errors.New("invalid IP address")
	}
	if addr.IsUnspecified() {
		return errors.New("unspecified IP address is not allowed")
	}
	if addr.IsMulticast() {
		return errors.New("multicast IP address is not allowed")
	}
	if addr.IsLoopback() && !v.cfg.AllowLoopbackUpstreams {
		return errors.New("loopback IP address is not allowed")
	}
	if (addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()) && !v.cfg.AllowLinkLocalUpstreams {
		return errors.New("link-local/metadata IP address is not allowed")
	}
	if (addr.IsPrivate() || cgnatPrefix.Contains(addr)) && !allowPrivate {
		return errors.New("private IP address is not allowed")
	}
	return nil
}
