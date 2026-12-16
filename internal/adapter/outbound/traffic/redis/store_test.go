package redis

import (
	"context"
	"errors"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

type mockClient struct {
	evalErr error
	evalRes any
	closed  bool
}

func (m *mockClient) Eval(ctx context.Context, script string, keys []string, args ...interface{}) *goredis.Cmd {
	cmd := goredis.NewCmd(ctx)
	if m.evalErr != nil {
		cmd.SetErr(m.evalErr)
		return cmd
	}
	cmd.SetVal(m.evalRes)
	return cmd
}

func (m *mockClient) EvalSha(ctx context.Context, sha1 string, keys []string, args ...interface{}) *goredis.Cmd {
	return m.Eval(ctx, "", keys, args...)
}

func (m *mockClient) EvalRO(ctx context.Context, script string, keys []string, args ...interface{}) *goredis.Cmd {
	return m.Eval(ctx, script, keys, args...)
}

func (m *mockClient) EvalShaRO(ctx context.Context, sha1 string, keys []string, args ...interface{}) *goredis.Cmd {
	return m.Eval(ctx, "", keys, args...)
}

func (m *mockClient) ScriptExists(ctx context.Context, hashes ...string) *goredis.BoolSliceCmd {
	cmd := goredis.NewBoolSliceCmd(ctx)
	res := make([]bool, len(hashes))
	for i := range res {
		res[i] = true
	}
	cmd.SetVal(res)
	return cmd
}

func (m *mockClient) ScriptLoad(ctx context.Context, script string) *goredis.StringCmd {
	cmd := goredis.NewStringCmd(ctx)
	cmd.SetVal("sha")
	return cmd
}

func (m *mockClient) Close() error {
	m.closed = true
	return nil
}

func TestRedisStoreAllowAndFailModes(t *testing.T) {
	ctx := context.Background()

	mc := &mockClient{evalRes: []interface{}{int64(1), int64(9), int64(0)}}
	sOpen, err := NewStore(mc, Config{FailMode: FailOpen})
	if err != nil {
		t.Fatal(err)
	}
	ok, rem, retry, err := sOpen.Allow(ctx, "k1", 10, 10)
	if err != nil || !ok || rem != 9 || retry != 0 {
		t.Fatalf("unexpected allow: %v %d %v %v", ok, rem, retry, err)
	}

	mc.evalRes = []interface{}{int64(0), int64(0), int64(250)}
	ok, rem, retry, err = sOpen.Allow(ctx, "k1", 10, 10)
	if err != nil || ok || rem != 0 || retry != 250*time.Millisecond {
		t.Fatalf("unexpected deny: %v %d %v %v", ok, rem, retry, err)
	}

	mc.evalErr = errors.New("redis down")
	ok, _, _, err = sOpen.Allow(ctx, "k1", 10, 10)
	if err != nil || !ok {
		t.Fatalf("fail_open should allow on error: ok=%v err=%v", ok, err)
	}

	sClosed, err := NewStore(mc, Config{FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	ok, _, _, err = sClosed.Allow(ctx, "k1", 10, 10)
	if err == nil || ok {
		t.Fatalf("fail_closed should deny with error: ok=%v err=%v", ok, err)
	}
}

func TestRedisStoreCircuitFailModes(t *testing.T) {
	ctx := context.Background()
	mc := &mockClient{evalRes: int64(0)}

	sOpen, err := NewStore(mc, Config{FailMode: FailOpen})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := sOpen.CircuitAllow(ctx, "cb1", 1)
	if err != nil || ok {
		t.Fatalf("expected circuit block: ok=%v err=%v", ok, err)
	}

	mc.evalErr = errors.New("redis down")
	ok, err = sOpen.CircuitAllow(ctx, "cb1", 1)
	if err != nil || !ok {
		t.Fatalf("fail_open should allow circuit on error: ok=%v err=%v", ok, err)
	}
	if err := sOpen.CircuitRecord(ctx, "cb1", true, 3, time.Second, time.Second); err != nil {
		t.Fatalf("fail_open record should swallow error: %v", err)
	}

	sClosed, err := NewStore(mc, Config{FailMode: FailClosed})
	if err != nil {
		t.Fatal(err)
	}
	ok, err = sClosed.CircuitAllow(ctx, "cb1", 1)
	if err == nil || ok {
		t.Fatalf("fail_closed should block circuit on error: ok=%v err=%v", ok, err)
	}
	if err := sClosed.CircuitRecord(ctx, "cb1", true, 3, time.Second, time.Second); err == nil {
		t.Fatal("fail_closed record should return error")
	}
}

func BenchmarkRedisStoreAllowMock(b *testing.B) {
	ctx := context.Background()
	mc := &mockClient{evalRes: []interface{}{int64(1), int64(9), int64(0)}}
	s, _ := NewStore(mc, Config{FailMode: FailOpen})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, _, _ = s.Allow(ctx, "bench", 100, 10)
	}
}
