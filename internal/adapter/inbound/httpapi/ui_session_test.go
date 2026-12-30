package httpapi

import (
	"testing"
	"time"
)

func TestUISessionStorePrunesExpiredOverCap(t *testing.T) {
	st := newUISessionStore(time.Millisecond)
	for range 1025 {
		if _, err := st.create("key-hash"); err != nil {
			t.Fatalf("create session: %v", err)
		}
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := st.create("key-hash"); err != nil {
		t.Fatalf("create session after expiry: %v", err)
	}

	st.mu.RLock()
	count := len(st.sessions)
	st.mu.RUnlock()
	if count != 1 {
		t.Fatalf("expected expired sessions to be pruned over cap, got %d sessions", count)
	}
}
