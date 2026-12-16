package traffic

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/sekai-labs/kekkai/internal/core/domain"
)

type CookieVerifier interface {
	Issue(subject, clientIP string, ttl time.Duration) (string, error)
	Verify(token, clientIP string, bindIP bool) (string, bool)
}

type KeySpec struct {
	Mode               domain.KeyMode
	HeaderName         string
	CookieName         string
	RequireValidCookie bool
	SubnetPrefix       int
	UseForwardedIP     bool
	BindIP             bool
}

func ExtractClientIP(r *http.Request, useForwarded bool) string {
	if r == nil {
		return ""
	}
	if useForwarded {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for _, part := range strings.Split(xff, ",") {
				ipStr := strings.TrimSpace(part)
				if ip := net.ParseIP(ipStr); ip != nil {
					return ip.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
		return host
	}
	if ip := net.ParseIP(strings.TrimSpace(r.RemoteAddr)); ip != nil {
		return ip.String()
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func ExtractKey(r *http.Request, scope string, spec KeySpec, verifier CookieVerifier) (string, bool) {
	if r == nil {
		return "", false
	}
	switch spec.Mode {
	case domain.KeyModeOff, "":
		return "", false
	case domain.KeyModeGlobal:
		return scope + ":global", true
	case domain.KeyModePerIP, domain.KeyModeAdaptive:
		ip := ExtractClientIP(r, spec.UseForwardedIP)
		if ip == "" {
			return "", false
		}
		return scope + ":ip:" + ip, true
	case domain.KeyModePerIPSubnet:
		ipStr := ExtractClientIP(r, spec.UseForwardedIP)
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return "", false
		}
		if v4 := ip.To4(); v4 != nil {
			prefix := spec.SubnetPrefix
			if prefix <= 0 || prefix > 32 {
				prefix = 24
			}
			mask := net.CIDRMask(prefix, 32)
			return scope + ":subnet:" + v4.Mask(mask).String(), true
		}
		prefix := spec.SubnetPrefix
		if prefix <= 0 || prefix > 128 {
			prefix = 64
		}
		mask := net.CIDRMask(prefix, 128)
		return scope + ":subnet:" + ip.Mask(mask).String(), true
	case domain.KeyModePerHeader:
		hdr := strings.TrimSpace(spec.HeaderName)
		if hdr == "" {
			return "", false
		}
		val := strings.TrimSpace(r.Header.Get(hdr))
		if val == "" {
			return "", false
		}
		return scope + ":hdr:" + val, true
	case domain.KeyModePerCookie:
		name := strings.TrimSpace(spec.CookieName)
		if name == "" {
			name = "kekkai_gate"
		}
		c, err := r.Cookie(name)
		if err != nil || c == nil || c.Value == "" {
			return "", false
		}
		if spec.RequireValidCookie && verifier != nil {
			ip := ExtractClientIP(r, spec.UseForwardedIP)
			subj, ok := verifier.Verify(c.Value, ip, spec.BindIP)
			if !ok {
				return "", false
			}
			return scope + ":cookie:" + subj, true
		}
		return scope + ":cookie:" + c.Value, true
	default:
		return "", false
	}
}

func MatchRequest(r *http.Request, paths, methods []string) bool {
	if r == nil {
		return false
	}
	if len(methods) > 0 {
		matched := false
		for _, m := range methods {
			if strings.EqualFold(strings.TrimSpace(m), r.Method) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(paths) > 0 {
		p := r.URL.Path
		matched := false
		for _, pat := range paths {
			pat = strings.TrimSpace(pat)
			if pat == "" {
				continue
			}
			if strings.HasSuffix(pat, "*") {
				if strings.HasPrefix(p, strings.TrimSuffix(pat, "*")) {
					matched = true
					break
				}
			} else if p == pat || strings.HasPrefix(p, pat) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}
