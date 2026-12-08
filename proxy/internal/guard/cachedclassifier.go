package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ananya1806/ToolWall/proxy/internal/cache"
)

// CachedClassifier puts a score cache in front of a Classifier.
//
// It caches scores and applies the threshold itself, so the verdict always
// follows the current threshold. The cache key includes the model identity
// (model, device, precision, window), read from the classifier service, so a
// different model never reuses old scores. If the identity cannot be read,
// the cache is bypassed rather than risk mixing models.
//
// Concurrent misses on the same text are scanned once (no stampede).
type CachedClassifier struct {
	Inner     Classifier
	Cache     *cache.Tiered
	Threshold float64
	ModelID   func(ctx context.Context) (string, error)

	idMu    sync.Mutex
	id      string
	idRetry time.Time // after a failed identity lookup, do not retry before this

	flMu     sync.Mutex
	inflight map[string]*call

	bypassed, coalesced int64
}

type call struct {
	done  chan struct{}
	score float64
	err   error
}

// CacheStats adds the classifier's own counters to the cache's.
type CacheStats struct {
	cache.Stats
	Bypassed  int64  `json:"bypassed"`  // lookups skipped: model identity unknown
	Coalesced int64  `json:"coalesced"` // misses that waited for an identical scan in flight
	ModelID   string `json:"model_id"`
}

func (c *CachedClassifier) modelID(ctx context.Context) (string, error) {
	c.idMu.Lock()
	defer c.idMu.Unlock()
	if c.id != "" {
		return c.id, nil
	}
	if time.Now().Before(c.idRetry) {
		return "", fmt.Errorf("classifier identity unknown")
	}
	id, err := c.ModelID(ctx)
	if err != nil {
		c.idRetry = time.Now().Add(time.Second) // a dead classifier must not cost every call a lookup
		return "", err
	}
	c.id = id
	return id, nil
}

// Classify returns one score per text, scanning only texts not in the cache.
func (c *CachedClassifier) Classify(ctx context.Context, texts []string) ([]Score, error) {
	id, err := c.modelID(ctx)
	if err != nil {
		c.flMu.Lock()
		c.bypassed++
		c.flMu.Unlock()
		scores, err := c.Inner.Classify(ctx, texts)
		if err != nil {
			return nil, err
		}
		for i := range scores {
			scores[i].Malicious = scores[i].Score >= c.Threshold
		}
		return scores, nil
	}

	out := make([]Score, len(texts))
	for i, t := range texts {
		s, err := c.score(ctx, cache.Key(id, t), t)
		if err != nil {
			return nil, err
		}
		out[i] = Score{Score: s, Malicious: s >= c.Threshold}
	}
	return out, nil
}

func (c *CachedClassifier) score(ctx context.Context, key, text string) (float64, error) {
	if s, ok := c.Cache.Get(ctx, key); ok {
		return s, nil
	}
	c.flMu.Lock()
	if c.inflight == nil {
		c.inflight = map[string]*call{}
	}
	if cl, ok := c.inflight[key]; ok {
		c.coalesced++
		c.flMu.Unlock()
		select {
		case <-cl.done:
			return cl.score, cl.err
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	cl := &call{done: make(chan struct{})}
	c.inflight[key] = cl
	c.flMu.Unlock()

	scores, err := c.Inner.Classify(ctx, []string{text})
	if err == nil && len(scores) != 1 {
		err = fmt.Errorf("classifier returned %d scores for 1 text", len(scores))
	}
	if err == nil {
		cl.score = scores[0].Score
		c.Cache.Set(ctx, key, cl.score) // errors are never cached
	}
	cl.err = err
	c.flMu.Lock()
	delete(c.inflight, key)
	c.flMu.Unlock()
	close(cl.done)
	return cl.score, err
}

// Stats snapshots cache and classifier counters.
func (c *CachedClassifier) Stats() CacheStats {
	c.flMu.Lock()
	b, co := c.bypassed, c.coalesced
	c.flMu.Unlock()
	c.idMu.Lock()
	id := c.id
	c.idMu.Unlock()
	return CacheStats{Stats: c.Cache.Stats(), Bypassed: b, Coalesced: co, ModelID: id}
}

// HealthzModelID reads the model identity from the classifier service's
// /healthz (same host as the /classify URL).
func HealthzModelID(classifyURL string) func(ctx context.Context) (string, error) {
	u := strings.TrimSuffix(classifyURL, "/classify") + "/healthz"
	client := &http.Client{Timeout: 2 * time.Second}
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		var h struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&h); err != nil || h.Model == "" {
			return "", fmt.Errorf("classifier /healthz: no model identity (%v)", err)
		}
		return h.Model, nil
	}
}
