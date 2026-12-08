package cache

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

var ctx = context.Background()

func TestKeyDependsOnModelAndText(t *testing.T) {
	a := Key("prompt-guard-2 window 256", "hello")
	if a != Key("prompt-guard-2 window 256", "hello") {
		t.Fatal("key must be deterministic")
	}
	if a == Key("prompt-guard-2 window 512", "hello") {
		t.Fatal("a different window must be a different key (old scores invalid)")
	}
	if a == Key("prompt-guard-2 window 256", "hello!") {
		t.Fatal("a different text must be a different key")
	}
	// Separators prevent ambiguity between model id and text boundaries.
	if Key("ab", "c") == Key("a", "bc") {
		t.Fatal("key must not be ambiguous across the model/text boundary")
	}
}

func TestMemoryLRUEvictsLeastRecentlyUsed(t *testing.T) {
	m := NewMemory(2, time.Hour)
	m.Set(ctx, "a", 0.1)
	m.Set(ctx, "b", 0.2)
	m.Get(ctx, "a") // a is now most recent
	m.Set(ctx, "c", 0.3)
	if _, ok, _ := m.Get(ctx, "b"); ok {
		t.Fatal("b was least recently used and should be evicted")
	}
	if s, ok, _ := m.Get(ctx, "a"); !ok || s != 0.1 {
		t.Fatal("a should survive")
	}
	if m.Len() != 2 {
		t.Fatalf("len = %d", m.Len())
	}
}

func TestMemoryTTL(t *testing.T) {
	m := NewMemory(10, time.Minute)
	now := time.Now()
	m.now = func() time.Time { return now }
	m.Set(ctx, "k", 0.9)
	now = now.Add(2 * time.Minute)
	if _, ok, _ := m.Get(ctx, "k"); ok {
		t.Fatal("expired entry must not be returned")
	}
}

type failingStore struct{}

func (failingStore) Get(context.Context, string) (float64, bool, error) {
	return 0, false, errors.New("down")
}
func (failingStore) Set(context.Context, string, float64) error { return errors.New("down") }

func TestTieredSurvivesL2Failure(t *testing.T) {
	tc := &Tiered{L1: NewMemory(10, time.Hour), L2: failingStore{}}
	if _, ok := tc.Get(ctx, "x"); ok {
		t.Fatal("miss expected")
	}
	tc.Set(ctx, "x", 0.5)
	if s, ok := tc.Get(ctx, "x"); !ok || s != 0.5 {
		t.Fatal("memory tier must keep working when Valkey is down")
	}
	st := tc.Stats()
	// The Get fails on Valkey; the Set right after skips it (backoff).
	if st.Errors != 1 || st.SkippedL2 != 1 || st.HitsL1 != 1 || st.Misses != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestTieredFillsMemoryFromL2(t *testing.T) {
	l2 := NewMemory(10, time.Hour) // stands in for Valkey
	l2.Set(ctx, "k", 0.7)
	tc := &Tiered{L1: NewMemory(10, time.Hour), L2: l2}
	if s, ok := tc.Get(ctx, "k"); !ok || s != 0.7 {
		t.Fatal("L2 hit expected")
	}
	if _, ok := tc.Get(ctx, "k"); !ok || tc.Stats().HitsL1 != 1 {
		t.Fatal("second lookup should hit memory")
	}
}

// Runs against a real Valkey when TOOLWALL_TEST_VALKEY is set (e.g. 127.0.0.1:6379).
func TestValkeyRoundTrip(t *testing.T) {
	addr := os.Getenv("TOOLWALL_TEST_VALKEY")
	if addr == "" {
		t.Skip("set TOOLWALL_TEST_VALKEY to run against a live Valkey")
	}
	v := NewValkey(addr, time.Minute, time.Second)
	defer v.Close()
	key := Key("test-model", fmt.Sprintf("roundtrip-%d", time.Now().UnixNano()))
	if _, ok, err := v.Get(ctx, key); ok || err != nil {
		t.Fatalf("fresh key: ok=%v err=%v", ok, err)
	}
	if err := v.Set(ctx, key, 0.04321); err != nil {
		t.Fatal(err)
	}
	if s, ok, err := v.Get(ctx, key); !ok || err != nil || s != 0.04321 {
		t.Fatalf("got %v %v %v", s, ok, err)
	}
}

func TestValkeyDownIsAnErrorNotAHang(t *testing.T) {
	v := NewValkey("127.0.0.1:1", time.Minute, 200*time.Millisecond)
	defer v.Close()
	start := time.Now()
	if _, _, err := v.Get(ctx, "k"); err == nil {
		t.Fatal("expected an error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("a down Valkey must fail fast")
	}
}

func BenchmarkKey4KB(b *testing.B) {
	text := string(make([]byte, 4096))
	for i := 0; i < b.N; i++ {
		Key("prompt-guard-2 window 256", text)
	}
}

func BenchmarkMemoryGet(b *testing.B) {
	m := NewMemory(10_000, time.Hour)
	m.Set(ctx, "k", 0.5)
	for i := 0; i < b.N; i++ {
		m.Get(ctx, "k")
	}
}

func BenchmarkValkeyGet(b *testing.B) {
	addr := os.Getenv("TOOLWALL_TEST_VALKEY")
	if addr == "" {
		b.Skip("set TOOLWALL_TEST_VALKEY")
	}
	v := NewValkey(addr, time.Minute, time.Second)
	defer v.Close()
	v.Set(ctx, "toolwall:clf:bench", 0.5)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v.Get(ctx, "toolwall:clf:bench")
	}
}
