package mcpproxy

import (
	"slices"
	"sync"
	"time"
)

// Stats keeps the most recent latency samples so overhead percentiles can be
// read from a running proxy (GET /stats) without an external metrics stack.
type Stats struct {
	mu       sync.Mutex
	size     int
	overhead []time.Duration // time spent in the proxy itself
	total    []time.Duration // full request time as seen by the proxy
	next     int
	count    int64
}

// NewStats keeps the last size samples.
func NewStats(size int) *Stats {
	return &Stats{size: size, overhead: make([]time.Duration, 0, size), total: make([]time.Duration, 0, size)}
}

// Record adds one request's timings.
func (s *Stats) Record(overhead, total time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.overhead) < s.size {
		s.overhead = append(s.overhead, overhead)
		s.total = append(s.total, total)
	} else {
		s.overhead[s.next] = overhead
		s.total[s.next] = total
	}
	s.next = (s.next + 1) % s.size
	s.count++
}

// Reset clears all samples.
func (s *Stats) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.overhead, s.total, s.next, s.count = s.overhead[:0], s.total[:0], 0, 0
}

// Percentiles in milliseconds.
type Percentiles struct {
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
	Max float64 `json:"max_ms"`
}

// Snapshot is what GET /stats returns.
type Snapshot struct {
	Requests int64       `json:"requests"`
	Samples  int         `json:"samples"`
	Overhead Percentiles `json:"overhead"`
	Total    Percentiles `json:"total"`
}

// Snapshot computes percentiles over the retained samples.
func (s *Stats) Snapshot() Snapshot {
	s.mu.Lock()
	o, t, n := slices.Clone(s.overhead), slices.Clone(s.total), s.count
	s.mu.Unlock()
	return Snapshot{Requests: n, Samples: len(o), Overhead: percentiles(o), Total: percentiles(t)}
}

func percentiles(d []time.Duration) Percentiles {
	if len(d) == 0 {
		return Percentiles{}
	}
	slices.Sort(d)
	at := func(q float64) float64 {
		i := int(q*float64(len(d)-1) + 0.5)
		return float64(d[i].Microseconds()) / 1000
	}
	return Percentiles{P50: at(0.50), P95: at(0.95), P99: at(0.99), Max: at(1)}
}
