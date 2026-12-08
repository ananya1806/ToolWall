// Package state shares per-session security state between ToolWall
// instances, so a session can move from one instance to another (load
// balancer, restart, scale-out) without losing its taint labels.
//
// Model: each session is an append-only list of events (trusted text,
// untrusted tool output, "flagged"). Instances keep a local replica and, before
// every decision, fetch only the events added since they last looked: one
// round trip, and the bytes moved are only what is new.
//
// Security state has no TTL. Valkey's eviction policy (volatile-lru) only
// evicts keys that carry a TTL, so a session's labels can never be dropped
// silently to make room for cache entries. Idle sessions are removed by an
// explicit janitor instead. If a session's list is shorter than what an
// instance already applied (deleted, flushed, failed over to an empty
// replica), the caller is told the state was lost and must fail safe.
package state

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Event kinds.
const (
	Trusted   = "trusted"
	Untrusted = "untrusted"
	Flag      = "flag"
)

// Event is one change to a session's security state.
type Event struct {
	Kind   string `json:"k"`
	Source string `json:"s,omitempty"` // tool name for untrusted output
	Text   string `json:"t"`           // trusted text, tool output, or flag reason
}

// ErrStateLost means the shared state no longer holds events this instance
// already applied.
var ErrStateLost = errors.New("session state lost from shared store")

// Store holds session event lists.
type Store interface {
	// Append adds an event and returns the list length after it.
	Append(ctx context.Context, session string, ev Event) (int64, error)
	// Since returns events from index `from` (0-based) and the list length.
	Since(ctx context.Context, session string, from int64) ([]Event, int64, error)
}

// ---------------------------------------------------------------- Valkey

// Valkey stores each session as a list `toolwall:sess:<id>` and tracks
// activity in the sorted set `toolwall:sessions` (score = last write, unix s).
type Valkey struct {
	c       *redis.Client
	timeout time.Duration
}

const sessionsKey = "toolwall:sessions"

func sessKey(id string) string { return "toolwall:sess:" + id }

// NewValkey connects lazily.
func NewValkey(addr string, timeout time.Duration) *Valkey {
	return &Valkey{c: redis.NewClient(&redis.Options{Addr: addr, DialTimeout: timeout,
		ReadTimeout: timeout, WriteTimeout: timeout, MaxRetries: 0, PoolSize: 64}), timeout: timeout}
}

func (v *Valkey) Append(ctx context.Context, session string, ev Event) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	b, _ := json.Marshal(ev)
	var n *redis.IntCmd
	// A plain pipeline, not MULTI/EXEC: RPUSH is atomic on its own and the
	// activity score does not need to change in the same instant.
	_, err := v.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		n = p.RPush(ctx, sessKey(session), b)
		p.ZAdd(ctx, sessionsKey, redis.Z{Score: float64(time.Now().Unix()), Member: session})
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n.Val(), nil
}

func (v *Valkey) Since(ctx context.Context, session string, from int64) ([]Event, int64, error) {
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	var ln *redis.IntCmd
	var rng *redis.StringSliceCmd
	_, err := v.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		ln = p.LLen(ctx, sessKey(session))
		rng = p.LRange(ctx, sessKey(session), from, -1)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	n := ln.Val()
	if n < from {
		return nil, n, ErrStateLost
	}
	out := make([]Event, 0, len(rng.Val()))
	for _, s := range rng.Val() {
		var e Event
		if err := json.Unmarshal([]byte(s), &e); err != nil {
			return nil, n, err
		}
		out = append(out, e)
	}
	return out, n, nil
}

// Expire deletes sessions idle for longer than ttl; returns how many.
func (v *Valkey) Expire(ctx context.Context, ttl time.Duration) (int, error) {
	cutoff := strconv.FormatInt(time.Now().Add(-ttl).Unix(), 10)
	ids, err := v.c.ZRangeByScore(ctx, sessionsKey, &redis.ZRangeBy{Min: "-inf", Max: cutoff, Count: 1000}).Result()
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	keys := make([]string, len(ids))
	members := make([]any, len(ids))
	for i, id := range ids {
		keys[i], members[i] = sessKey(id), id
	}
	_, err = v.c.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Del(ctx, keys...)
		p.ZRem(ctx, sessionsKey, members...)
		return nil
	})
	return len(ids), err
}

// Ping checks connectivity.
func (v *Valkey) Ping(ctx context.Context) error { return v.c.Ping(ctx).Err() }

// Close releases connections.
func (v *Valkey) Close() error { return v.c.Close() }

// ---------------------------------------------------------------- memory

// Memory is an in-process Store, for tests and single-instance use.
type Memory struct {
	mu   sync.Mutex
	logs map[string][]Event
}

func NewMemory() *Memory { return &Memory{logs: map[string][]Event{}} }

func (m *Memory) Append(_ context.Context, session string, ev Event) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs[session] = append(m.logs[session], ev)
	return int64(len(m.logs[session])), nil
}

func (m *Memory) Since(_ context.Context, session string, from int64) ([]Event, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.logs[session]
	n := int64(len(l))
	if n < from {
		return nil, n, ErrStateLost
	}
	return append([]Event(nil), l[from:]...), n, nil
}

// Drop deletes a session (tests: simulate eviction or failover).
func (m *Memory) Drop(session string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.logs, session)
}
