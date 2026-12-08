package guard

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrBreakerOpen is returned without calling the classifier while the
// breaker is open.
var ErrBreakerOpen = errors.New("classifier circuit breaker open")

// Breaker is a circuit breaker around a Classifier.
//
//	closed    → calls go through; Threshold consecutive failures open it.
//	open      → calls fail at once (no timeout wait) for Cooldown.
//	half-open → one probe call goes through; success closes, failure reopens.
//
// Without it, a dead classifier costs every tool call the full classify
// timeout (2 s) before the failure mode applies. With it, only the first
// Threshold calls pay that; the rest fail in microseconds, and recovery is
// noticed within Cooldown of the classifier coming back.
type Breaker struct {
	Inner     Classifier
	Threshold int
	Cooldown  time.Duration

	mu        sync.Mutex
	state     string // closed | open | half-open
	failures  int
	openedAt  time.Time
	probing   bool
	opens     int64
	rejected  int64
	lastError string
	now       func() time.Time
}

// NewBreaker wraps inner.
func NewBreaker(inner Classifier, threshold int, cooldown time.Duration) *Breaker {
	return &Breaker{Inner: inner, Threshold: threshold, Cooldown: cooldown, state: "closed", now: time.Now}
}

// BreakerStats is reported in /stats and /readyz.
type BreakerStats struct {
	State     string `json:"state"`
	Opens     int64  `json:"opens"`
	Rejected  int64  `json:"rejected"` // calls failed fast while open
	LastError string `json:"last_error,omitempty"`
}

func (b *Breaker) Stats() BreakerStats {
	b.mu.Lock()
	defer b.mu.Unlock()
	return BreakerStats{State: b.state, Opens: b.opens, Rejected: b.rejected, LastError: b.lastError}
}

func (b *Breaker) allow() (probe bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case "open":
		if b.now().Sub(b.openedAt) < b.Cooldown {
			b.rejected++
			return false, ErrBreakerOpen
		}
		b.state = "half-open"
		fallthrough
	case "half-open":
		if b.probing {
			b.rejected++
			return false, ErrBreakerOpen
		}
		b.probing = true
		return true, nil
	}
	return false, nil
}

func (b *Breaker) Classify(ctx context.Context, texts []string) ([]Score, error) {
	probe, err := b.allow()
	if err != nil {
		return nil, err
	}
	scores, err := b.Inner.Classify(ctx, texts)
	b.mu.Lock()
	defer b.mu.Unlock()
	if probe {
		b.probing = false
	}
	// A caller that gave up (its context ended) says nothing about the classifier.
	if err != nil && ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, err
	}
	if err == nil {
		b.failures, b.state = 0, "closed"
		return scores, nil
	}
	b.failures++
	b.lastError = err.Error()
	if probe || b.failures >= b.Threshold {
		if b.state != "open" {
			b.opens++
		}
		b.state, b.openedAt = "open", b.now()
	}
	return nil, err
}
