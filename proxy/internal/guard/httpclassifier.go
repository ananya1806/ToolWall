package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HTTPClassifier calls the classifier service (classifier/server.py).
type HTTPClassifier struct {
	URL    string // e.g. http://127.0.0.1:8010/classify
	Client *http.Client
}

// NewHTTPClassifier returns a client with pooled connections.
func NewHTTPClassifier(url string) *HTTPClassifier {
	return &HTTPClassifier{URL: url, Client: &http.Client{
		Timeout:   10 * time.Second, // outer bound; callers pass tighter deadlines via ctx
		Transport: &http.Transport{MaxIdleConnsPerHost: 32, IdleConnTimeout: 90 * time.Second},
	}}
}

// Classify sends texts and returns one score per text, in order.
func (c *HTTPClassifier) Classify(ctx context.Context, texts []string) ([]Score, error) {
	body, _ := json.Marshal(map[string]any{"texts": texts})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("classifier: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("classifier: HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	var out struct {
		Results []Score `json:"results"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("classifier: bad response: %w", err)
	}
	if len(out.Results) != len(texts) {
		return nil, fmt.Errorf("classifier: %d results for %d texts", len(out.Results), len(texts))
	}
	return out.Results, nil
}
