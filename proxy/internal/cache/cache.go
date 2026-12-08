// Package cache stores classifier scores so the same tool output is never
// scanned twice.
//
// What is cached: the raw injection *score*, never the malicious/benign
// verdict. The threshold is applied after the lookup, so changing it can
// never serve a stale verdict.
//
// Key: sha256 over a version tag, the classifier's model identity (model,
// device, precision, window size) and the exact text. A different model or
// window is a different key, so swapping either invalidates everything
// without a flush.
//
// Tiers: an in-process LRU (fast, per instance) in front of Valkey (shared
// across proxy instances, survives restarts). A cache failure never fails a
// request: errors are counted and the lookup is treated as a miss.
//
// Not cached: Cedar policy decisions. A decision costs ~4 µs; a Valkey round
// trip costs far more, so caching them would make ToolWall slower.
package cache

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// keyVersion changes if the key layout or the meaning of a stored value changes.
const keyVersion = "v1"

// Key derives the cache key for one text scored by one model configuration.
func Key(modelID, text string) string {
	h := sha256.New()
	h.Write([]byte(keyVersion))
	h.Write([]byte{0})
	h.Write([]byte(modelID))
	h.Write([]byte{0})
	h.Write([]byte(text))
	return "toolwall:clf:" + keyVersion + ":" + hex.EncodeToString(h.Sum(nil))
}

// Store is a score cache tier.
type Store interface {
	Get(ctx context.Context, key string) (score float64, ok bool, err error)
	Set(ctx context.Context, key string, score float64) error
}

// Stats counts lookups since start.
type Stats struct {
	Hits      int64 `json:"hits"`
	HitsL1    int64 `json:"hits_memory"`
	HitsL2    int64 `json:"hits_valkey"`
	Misses    int64 `json:"misses"`
	Errors    int64 `json:"errors"`
	SkippedL2 int64 `json:"skipped_valkey"` // lookups that skipped Valkey after a recent error
	MemoryLen int   `json:"memory_entries"`
}

// ---------------------------------------------------------------- memory LRU

// Memory is a size-bounded LRU with a TTL. Safe for concurrent use.
type Memory struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	ll    *list.List
	items map[string]*list.Element
	now   func() time.Time
}

type entry struct {
	key     string
	score   float64
	expires time.Time
}

// NewMemory returns an LRU holding up to capacity entries for ttl each.
func NewMemory(capacity int, ttl time.Duration) *Memory {
	return &Memory{cap: capacity, ttl: ttl, ll: list.New(), items: map[string]*list.Element{}, now: time.Now}
}

func (m *Memory) Get(_ context.Context, key string) (float64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	el, ok := m.items[key]
	if !ok {
		return 0, false, nil
	}
	e := el.Value.(*entry)
	if m.now().After(e.expires) {
		m.ll.Remove(el)
		delete(m.items, key)
		return 0, false, nil
	}
	m.ll.MoveToFront(el)
	return e.score, true, nil
}

func (m *Memory) Set(_ context.Context, key string, score float64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if el, ok := m.items[key]; ok {
		e := el.Value.(*entry)
		e.score, e.expires = score, m.now().Add(m.ttl)
		m.ll.MoveToFront(el)
		return nil
	}
	m.items[key] = m.ll.PushFront(&entry{key: key, score: score, expires: m.now().Add(m.ttl)})
	for m.ll.Len() > m.cap {
		old := m.ll.Back()
		m.ll.Remove(old)
		delete(m.items, old.Value.(*entry).key)
	}
	return nil
}

// Len returns the number of entries.
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ll.Len()
}

// ---------------------------------------------------------------- Valkey

// Valkey stores scores in Valkey (or any Redis-protocol server) with a TTL.
// Entries carry a TTL, so Valkey's volatile-lru policy may evict them under
// memory pressure; security state elsewhere has no TTL and is never evicted.
type Valkey struct {
	client  *redis.Client
	ttl     time.Duration
	timeout time.Duration
}

// NewValkey connects lazily; a down server shows up as errors, not a crash.
func NewValkey(addr string, ttl, timeout time.Duration) *Valkey {
	return &Valkey{client: redis.NewClient(&redis.Options{Addr: addr, DialTimeout: timeout,
		ReadTimeout: timeout, WriteTimeout: timeout, MaxRetries: 0}), ttl: ttl, timeout: timeout}
}

func (v *Valkey) Get(ctx context.Context, key string) (float64, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	s, err := v.client.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false, err
	}
	return f, true, nil
}

func (v *Valkey) Set(ctx context.Context, key string, score float64) error {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	return v.client.Set(ctx, key, strconv.FormatFloat(score, 'g', -1, 64), v.ttl).Err()
}

// Ping checks connectivity.
func (v *Valkey) Ping(ctx context.Context) error { return v.client.Ping(ctx).Err() }

// Close releases connections.
func (v *Valkey) Close() error { return v.client.Close() }

// ---------------------------------------------------------------- tiers

// Tiered reads memory first, then Valkey (filling memory on a Valkey hit),
// and writes both. Either tier may be nil.
//
// After a Valkey error, Valkey is skipped for L2Backoff (default 1 s): a down
// Valkey whose port still accepts connections would otherwise cost every
// lookup its full timeout.
type Tiered struct {
	L1        *Memory
	L2        Store
	L2Backoff time.Duration

	hitsL1, hitsL2, misses, errs, skipped atomic.Int64
	l2DownUntil                           atomic.Int64 // unix nanos
}

func (t *Tiered) l2Usable() bool {
	if t.L2 == nil {
		return false
	}
	if time.Now().UnixNano() < t.l2DownUntil.Load() {
		t.skipped.Add(1)
		return false
	}
	return true
}

func (t *Tiered) l2Failed() {
	t.errs.Add(1)
	b := t.L2Backoff
	if b == 0 {
		b = time.Second
	}
	t.l2DownUntil.Store(time.Now().Add(b).UnixNano())
}

// Get looks up a score. Errors are counted and reported as a miss.
func (t *Tiered) Get(ctx context.Context, key string) (float64, bool) {
	if t.L1 != nil {
		if s, ok, _ := t.L1.Get(ctx, key); ok {
			t.hitsL1.Add(1)
			return s, true
		}
	}
	if t.l2Usable() {
		s, ok, err := t.L2.Get(ctx, key)
		if err != nil {
			t.l2Failed()
		} else if ok {
			t.hitsL2.Add(1)
			if t.L1 != nil {
				_ = t.L1.Set(ctx, key, s)
			}
			return s, true
		}
	}
	t.misses.Add(1)
	return 0, false
}

// Set stores a score in every tier. Errors are counted, never returned.
func (t *Tiered) Set(ctx context.Context, key string, score float64) {
	if t.L1 != nil {
		_ = t.L1.Set(ctx, key, score)
	}
	if t.l2Usable() {
		if err := t.L2.Set(ctx, key, score); err != nil {
			t.l2Failed()
		}
	}
}

// Stats snapshots the counters.
func (t *Tiered) Stats() Stats {
	s := Stats{HitsL1: t.hitsL1.Load(), HitsL2: t.hitsL2.Load(), Misses: t.misses.Load(), Errors: t.errs.Load(),
		SkippedL2: t.skipped.Load()}
	s.Hits = s.HitsL1 + s.HitsL2
	if t.L1 != nil {
		s.MemoryLen = t.L1.Len()
	}
	return s
}
