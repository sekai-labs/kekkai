package redis

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

type FailMode string

const (
	FailOpen   FailMode = "open"
	FailClosed FailMode = "closed"
)

type Config struct {
	Prefix   string
	FailMode FailMode
	KeyTTL   time.Duration
	MaxKeys  int
}

func DefaultConfig() Config {
	return Config{
		Prefix:   "kekkai:",
		FailMode: FailOpen,
		KeyTTL:   5 * time.Minute,
		MaxKeys:  100000,
	}
}

type Client interface {
	goredis.Scripter
	Close() error
}

var allowLua = goredis.NewScript(`
local key = KEYS[1]
local rps = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])

local data = redis.call("HMGET", key, "tokens", "ts")
local tokens = tonumber(data[1])
local ts = tonumber(data[2])

if tokens == nil or ts == nil then
	tokens = burst
	ts = now_ms
else
	local elapsed = (now_ms - ts) / 1000.0
	if elapsed > 0 then
		tokens = math.min(burst, tokens + elapsed * rps)
		ts = now_ms
	end
end

local allowed = 0
local retry_ms = 0
if tokens >= 1.0 then
	tokens = tokens - 1.0
	allowed = 1
else
	local deficit = 1.0 - tokens
	retry_ms = math.ceil((deficit / rps) * 1000.0)
	if retry_ms < 1 then
		retry_ms = 1
	end
end

redis.call("HSET", key, "tokens", tostring(tokens), "ts", tostring(ts))
redis.call("PEXPIRE", key, ttl_ms)
return {allowed, math.floor(tokens), retry_ms}
`)

var circuitAllowLua = goredis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local half_open_probes = tonumber(ARGV[2])

local data = redis.call("HMGET", key, "state", "open_until", "ho_count")
local state = tonumber(data[1])
if state == nil or state == 0 then
	return 1
end

if state == 1 then
	local open_until = tonumber(data[2]) or 0
	if now_ms < open_until then
		return 0
	end
	redis.call("HSET", key, "state", "2", "ho_count", "1")
	return 1
end

if state == 2 then
	local ho_count = tonumber(data[3]) or 0
	if ho_count < half_open_probes then
		redis.call("HSET", key, "ho_count", tostring(ho_count + 1))
		return 1
	end
	return 0
end

return 1
`)

var circuitRecordLua = goredis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local is_err = tonumber(ARGV[2])
local threshold = tonumber(ARGV[3])
local window_ms = tonumber(ARGV[4])
local block_ms = tonumber(ARGV[5])
local ttl_ms = tonumber(ARGV[6])

local data = redis.call("HMGET", key, "state", "win_start", "errors")
local state = tonumber(data[1]) or 0
local win_start = tonumber(data[2]) or 0
local errors = tonumber(data[3]) or 0

if state == 2 then
	if is_err == 1 then
		redis.call("HSET", key, "state", "1", "open_until", tostring(now_ms + block_ms), "ho_count", "0", "errors", "0")
	else
		redis.call("HSET", key, "state", "0", "ho_count", "0", "errors", "0", "win_start", "0")
	end
elseif state == 0 then
	if is_err == 1 then
		if win_start == 0 or (now_ms - win_start) > window_ms then
			win_start = now_ms
			errors = 1
		else
			errors = errors + 1
		end
		if errors >= threshold then
			redis.call("HSET", key, "state", "1", "open_until", tostring(now_ms + block_ms), "errors", "0", "win_start", "0")
		else
			redis.call("HSET", key, "state", "0", "win_start", tostring(win_start), "errors", tostring(errors))
		end
	elseif win_start ~= 0 and (now_ms - win_start) > window_ms then
		redis.call("HSET", key, "errors", "0", "win_start", "0")
	end
elseif state == 1 and is_err == 1 then
	redis.call("HSET", key, "open_until", tostring(now_ms + block_ms))
end

redis.call("PEXPIRE", key, ttl_ms)
return 1
`)

type Store struct {
	client Client
	cfg    Config
}

func NewStore(client Client, cfg Config) (*Store, error) {
	if client == nil {
		return nil, errors.New("redis client is required")
	}
	def := DefaultConfig()
	if cfg.Prefix == "" {
		cfg.Prefix = def.Prefix
	}
	switch FailMode(strings.ToLower(string(cfg.FailMode))) {
	case "", FailOpen:
		cfg.FailMode = FailOpen
	case FailClosed:
		cfg.FailMode = FailClosed
	default:
		return nil, fmt.Errorf("invalid redis fail_mode %q", cfg.FailMode)
	}
	if cfg.KeyTTL <= 0 {
		cfg.KeyTTL = def.KeyTTL
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = def.MaxKeys
	}
	return &Store{client: client, cfg: cfg}, nil
}

func (s *Store) Close() error {
	return s.client.Close()
}

func (s *Store) ActiveKeys() int {
	return 0
}

func (s *Store) MaxKeys() int {
	return s.cfg.MaxKeys
}

func (s *Store) Allow(ctx context.Context, key string, rps float64, burst int) (bool, int, time.Duration, error) {
	if rps <= 0 {
		return false, 0, time.Second, nil
	}
	if burst <= 0 {
		burst = 1
	}
	nowMs := time.Now().UnixMilli()
	ttlMs := s.cfg.KeyTTL.Milliseconds()
	res, err := allowLua.Run(ctx, s.client, []string{s.cfg.Prefix + "rl:" + key},
		strconv.FormatFloat(rps, 'f', -1, 64),
		burst,
		nowMs,
		ttlMs,
	).Slice()
	if err != nil {
		if s.cfg.FailMode == FailOpen {
			return true, burst, 0, nil
		}
		return false, 0, time.Second, err
	}
	if len(res) < 3 {
		if s.cfg.FailMode == FailOpen {
			return true, burst, 0, nil
		}
		return false, 0, time.Second, errors.New("unexpected redis allow script response")
	}
	allowed := toInt64(res[0]) == 1
	rem := int(toInt64(res[1]))
	retryMs := toInt64(res[2])
	return allowed, rem, time.Duration(retryMs) * time.Millisecond, nil
}

func (s *Store) CircuitAllow(ctx context.Context, key string, halfOpenProbes int) (bool, error) {
	if halfOpenProbes <= 0 {
		halfOpenProbes = 1
	}
	nowMs := time.Now().UnixMilli()
	res, err := circuitAllowLua.Run(ctx, s.client, []string{s.cfg.Prefix + "cb:" + key},
		nowMs,
		halfOpenProbes,
	).Int64()
	if err != nil {
		if s.cfg.FailMode == FailOpen {
			return true, nil
		}
		return false, err
	}
	return res == 1, nil
}

func (s *Store) CircuitRecord(ctx context.Context, key string, isErr bool, threshold int, window, blockDur time.Duration) error {
	if threshold <= 0 {
		threshold = 5
	}
	if window <= 0 {
		window = 10 * time.Second
	}
	if blockDur <= 0 {
		blockDur = 30 * time.Second
	}
	errFlag := 0
	if isErr {
		errFlag = 1
	}
	nowMs := time.Now().UnixMilli()
	ttlMs := (window + blockDur + s.cfg.KeyTTL).Milliseconds()
	_, err := circuitRecordLua.Run(ctx, s.client, []string{s.cfg.Prefix + "cb:" + key},
		nowMs,
		errFlag,
		threshold,
		window.Milliseconds(),
		blockDur.Milliseconds(),
		ttlMs,
	).Int64()
	if err != nil {
		if s.cfg.FailMode == FailOpen {
			return nil
		}
		return err
	}
	return nil
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	default:
		return 0
	}
}
