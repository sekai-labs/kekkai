package cookie

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Verifier struct {
	secret []byte
	now    func() time.Time
}

func NewVerifier(secret []byte) *Verifier {
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &Verifier{
		secret: cp,
		now:    func() time.Time { return time.Now().UTC() },
	}
}

func (v *Verifier) IsConfigured() bool {
	return v != nil && len(v.secret) > 0
}

func (v *Verifier) Issue(subject, clientIP string, ttl time.Duration) (string, error) {
	if !v.IsConfigured() {
		return "", errors.New("cookie secret is not configured")
	}
	if ttl <= 0 {
		return "", errors.New("cookie ttl must be positive")
	}

	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	exp := v.now().Add(ttl).Unix()
	ipPart := base64.RawURLEncoding.EncodeToString([]byte(normalizeIP(clientIP)))
	subPart := base64.RawURLEncoding.EncodeToString([]byte(subject))
	payload := fmt.Sprintf("v1.%d.%s.%s.%s", exp, ipPart, subPart, hex.EncodeToString(nonce))
	mac := hmac.New(sha256.New, v.secret)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

func (v *Verifier) Verify(token, clientIP string, bindIP bool) (string, bool) {
	if !v.IsConfigured() || token == "" {
		return "", false
	}
	lastDot := strings.LastIndexByte(token, '.')
	if lastDot <= 0 || lastDot == len(token)-1 {
		return "", false
	}
	payload := token[:lastDot]
	sigEncoded := token[lastDot+1:]

	gotSig, err := base64.RawURLEncoding.DecodeString(sigEncoded)
	if err != nil || len(gotSig) != sha256.Size {
		return "", false
	}

	mac := hmac.New(sha256.New, v.secret)
	mac.Write([]byte(payload))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(gotSig, expectedSig) {
		return "", false
	}

	parts := strings.Split(payload, ".")
	if len(parts) != 5 || parts[0] != "v1" {
		return "", false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return "", false
	}
	if v.now().Unix() >= expUnix {
		return "", false
	}

	if bindIP {
		boundIPBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(boundIPBytes) == 0 {
			return "", false
		}
		normClient := normalizeIP(clientIP)
		if normClient == "" {
			return "", false
		}
		if subtle.ConstantTimeCompare(boundIPBytes, []byte(normClient)) != 1 {
			return "", false
		}
	}

	subBytes, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return "", false
	}
	return string(subBytes), true
}

func normalizeIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}
