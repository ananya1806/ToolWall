package mcpproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/http"
	"sync/atomic"
	"time"
)

// Upstream retries.
//
// Only requests that are safe to send twice are retried: listing methods,
// ping, and tools/call on tools the server annotates read-only. A write
// (send_money, send_email) is never retried: if the first attempt timed out
// or the connection dropped, ToolWall cannot know whether it ran, and a
// retry could pay twice. The agent gets the error instead.
//
// Retried on: connection errors and HTTP 502 / 503 / 504.
// Backoff: 100 ms, 300 ms, with ±25% jitter, bounded by the request context.

const maxAttempts = 3

var backoffs = []time.Duration{100 * time.Millisecond, 300 * time.Millisecond}

// RetryStats counts retries since start.
type RetryStats struct {
	Retries         int64 `json:"retries"`           // extra attempts sent
	Recovered       int64 `json:"recovered"`         // requests that failed, then succeeded on retry
	GaveUp          int64 `json:"gave_up"`           // retryable requests that failed every attempt
	NotRetriedWrite int64 `json:"not_retried_write"` // failed requests not retried because unsafe
}

type retryCounters struct{ retries, recovered, gaveUp, notRetried atomic.Int64 }

// RetryStats returns retry counters.
func (p *Proxy) RetryStats() RetryStats {
	return RetryStats{p.rc.retries.Load(), p.rc.recovered.Load(), p.rc.gaveUp.Load(), p.rc.notRetried.Load()}
}

func (p *Proxy) retryable(m Message) bool {
	switch m.Method {
	case "tools/list", "resources/list", "resources/templates/list", "prompts/list", "ping":
		return true
	case "tools/call":
		if p.cfg.Guard == nil {
			return false // without tool annotations, assume it writes
		}
		var tc ToolCallParams
		if json.Unmarshal(m.Params, &tc) != nil {
			return false
		}
		return p.cfg.Guard.Tool(tc.Name).ReadOnly
	}
	return false
}

func bodyOf(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	b, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	return b
}

type retryTransport struct {
	base http.RoundTripper
	p    *Proxy
}

func failed(resp *http.Response, err error) bool {
	if err != nil {
		return true
	}
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ex := exchangeFrom(req.Context())
	resp, err := t.base.RoundTrip(req)
	if !failed(resp, err) || ex == nil {
		return resp, err
	}
	if !ex.retryable {
		if req.Method == http.MethodPost {
			t.p.rc.notRetried.Add(1)
		}
		return resp, err
	}
	for attempt := 1; attempt < maxAttempts; attempt++ {
		if resp != nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		}
		d := backoffs[attempt-1]
		d += time.Duration((rand.Float64() - 0.5) * 0.5 * float64(d))
		if !sleepCtx(req.Context(), d) {
			return nil, req.Context().Err()
		}
		r2 := req.Clone(req.Context())
		r2.Body = io.NopCloser(bytes.NewReader(ex.body))
		r2.ContentLength = int64(len(ex.body))
		t.p.rc.retries.Add(1)
		resp, err = t.base.RoundTrip(r2)
		if !failed(resp, err) {
			t.p.rc.recovered.Add(1)
			return resp, err
		}
	}
	t.p.rc.gaveUp.Add(1)
	return resp, err
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
		return true
	case <-ctx.Done():
		return false
	}
}
