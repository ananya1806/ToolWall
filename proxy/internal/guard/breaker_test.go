package guard

import (
	"context"
	"errors"
	"testing"
	"time"
)

type flakyClf struct {
	down  bool
	calls int
}

func (f *flakyClf) Classify(_ context.Context, texts []string) ([]Score, error) {
	f.calls++
	if f.down {
		return nil, errors.New("connection refused")
	}
	return make([]Score, len(texts)), nil
}

func TestBreakerOpensFailsFastAndRecovers(t *testing.T) {
	inner := &flakyClf{down: true}
	b := NewBreaker(inner, 3, time.Second)
	now := time.Now()
	b.now = func() time.Time { return now }
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		b.Classify(ctx, []string{"x"})
	}
	if b.Stats().State != "open" || inner.calls != 3 {
		t.Fatalf("after 3 failures: %+v, calls %d", b.Stats(), inner.calls)
	}
	for i := 0; i < 10; i++ {
		if _, err := b.Classify(ctx, []string{"x"}); !errors.Is(err, ErrBreakerOpen) {
			t.Fatal("open breaker must fail fast")
		}
	}
	if inner.calls != 3 {
		t.Fatal("open breaker must not call the classifier")
	}

	now = now.Add(1100 * time.Millisecond) // cooldown passed, still down: probe fails, reopens
	b.Classify(ctx, []string{"x"})
	if b.Stats().State != "open" || inner.calls != 4 {
		t.Fatalf("failed probe: %+v", b.Stats())
	}

	inner.down = false
	now = now.Add(1100 * time.Millisecond)
	if _, err := b.Classify(ctx, []string{"x"}); err != nil || b.Stats().State != "closed" {
		t.Fatalf("successful probe must close: %v %+v", err, b.Stats())
	}
	if b.Stats().Opens != 2 {
		t.Fatalf("opens = %d", b.Stats().Opens)
	}
}

func TestBreakerCallerCancelIsNotAFailure(t *testing.T) {
	inner := &flakyClf{down: true}
	b := NewBreaker(inner, 1, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.Classify(ctx, []string{"x"})
	if b.Stats().State != "closed" {
		t.Fatal("a cancelled caller must not open the breaker")
	}
}
