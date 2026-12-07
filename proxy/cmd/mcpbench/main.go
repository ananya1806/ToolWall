// Command mcpbench measures what ToolWall adds to an MCP tool call.
//
// It opens one MCP session directly to the server and one through the proxy,
// then calls the same tool through each, alternating A/B so drift on a noisy
// laptop (thermal throttling, background apps) hits both sides equally.
//
//	go run ./cmd/mcpbench -n 1000
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"
)

type session struct {
	name, url, id, proto string
	client               *http.Client
	nextID               int
}

func (s *session) post(msg map[string]any) ([]byte, http.Header, error) {
	if _, ok := msg["method"]; ok && msg["id"] == nil && !isNotification(msg) {
		s.nextID++
		msg["id"] = s.nextID
	}
	msg["jsonrpc"] = "2.0"
	body, _ := json.Marshal(msg)
	req, _ := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if s.id != "" {
		req.Header.Set("Mcp-Session-Id", s.id)
	}
	if s.proto != "" {
		req.Header.Set("Mcp-Protocol-Version", s.proto)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return b, resp.Header, fmt.Errorf("%s: HTTP %d: %s", s.name, resp.StatusCode, bytes.TrimSpace(b))
	}
	return b, resp.Header, err
}

func isNotification(m map[string]any) bool {
	method, _ := m["method"].(string)
	return len(method) > 14 && method[:14] == "notifications/"
}

func (s *session) init() error {
	b, hdr, err := s.post(map[string]any{"method": "initialize", "params": map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcpbench", "version": "0.1"},
	}})
	if err != nil {
		return err
	}
	s.id = hdr.Get("Mcp-Session-Id")
	// Pull the negotiated protocol version out of the (JSON or SSE) response.
	if i := bytes.Index(b, []byte(`"protocolVersion":"`)); i >= 0 {
		rest := b[i+len(`"protocolVersion":"`):]
		s.proto = string(rest[:bytes.IndexByte(rest, '"')])
	}
	_, _, err = s.post(map[string]any{"method": "notifications/initialized"})
	return err
}

func (s *session) call(tool string) (time.Duration, error) {
	start := time.Now()
	b, _, err := s.post(map[string]any{"method": "tools/call", "params": map[string]any{"name": tool, "arguments": map[string]any{}}})
	d := time.Since(start)
	if err == nil && !bytes.Contains(b, []byte(`"result"`)) {
		err = fmt.Errorf("%s: no result in response: %s", s.name, b)
	}
	return d, err
}

type pct struct{ p50, p95, p99, mean float64 }

func percentiles(d []time.Duration) pct {
	s := slices.Clone(d)
	slices.Sort(s)
	at := func(q float64) float64 { return float64(s[int(q*float64(len(s)-1)+0.5)].Microseconds()) / 1000 }
	var sum time.Duration
	for _, x := range s {
		sum += x
	}
	return pct{at(.5), at(.95), at(.99), float64(sum.Microseconds()) / 1000 / float64(len(s))}
}

func main() {
	direct := flag.String("direct", "http://127.0.0.1:8001/mcp", "MCP server URL")
	proxied := flag.String("proxy", "http://127.0.0.1:8080/mcp", "ToolWall URL")
	tool := flag.String("tool", "get_balance", "tool to call (no arguments)")
	n := flag.Int("n", 500, "calls per side")
	warmup := flag.Int("warmup", 50, "warmup calls per side (not measured)")
	conc := flag.Int("c", 1, "concurrent sessions per side")
	jsonOut := flag.Bool("json", false, "print results as JSON")
	flag.Parse()

	tr := &http.Transport{MaxIdleConns: 200, MaxIdleConnsPerHost: 200}
	mk := func(name, url string) []*session {
		var ss []*session
		for range *conc {
			s := &session{name: name, url: url, client: &http.Client{Transport: tr, Timeout: 30 * time.Second}}
			if err := s.init(); err != nil {
				fmt.Fprintln(os.Stderr, "init failed:", err)
				os.Exit(1)
			}
			ss = append(ss, s)
		}
		return ss
	}
	d, p := mk("direct", *direct), mk("proxy", *proxied)

	// Each worker alternates direct/proxy calls on its own session pair.
	run := func(count int, record bool) ([]time.Duration, []time.Duration, int) {
		var mu sync.Mutex
		var dl, pl []time.Duration
		errs := 0
		var wg sync.WaitGroup
		for w := range *conc {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range count / *conc {
					first, second := d[w], p[w]
					if i%2 == 1 { // alternate which side goes first
						first, second = second, first
					}
					for _, s := range []*session{first, second} {
						dur, err := s.call(*tool)
						mu.Lock()
						if err != nil {
							errs++
						} else if record {
							if s.name == "direct" {
								dl = append(dl, dur)
							} else {
								pl = append(pl, dur)
							}
						}
						mu.Unlock()
					}
				}
			}()
		}
		wg.Wait()
		return dl, pl, errs
	}

	run(*warmup, false)
	start := time.Now()
	dl, pl, errs := run(*n, true)
	elapsed := time.Since(start)
	if len(dl) == 0 || len(pl) == 0 {
		fmt.Fprintln(os.Stderr, "no successful calls; errors:", errs)
		os.Exit(1)
	}
	dp, pp := percentiles(dl), percentiles(pl)

	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(map[string]any{
			"tool": *tool, "n": len(dl), "concurrency": *conc, "errors": errs,
			"direct_ms": map[string]float64{"p50": dp.p50, "p95": dp.p95, "p99": dp.p99, "mean": dp.mean},
			"proxy_ms":  map[string]float64{"p50": pp.p50, "p95": pp.p95, "p99": pp.p99, "mean": pp.mean},
		})
		return
	}
	fmt.Printf("tool=%s  calls/side=%d  concurrency=%d  errors=%d  wall=%s\n\n", *tool, len(dl), *conc, errs, elapsed.Round(time.Millisecond))
	fmt.Printf("%-8s %9s %9s %9s %9s\n", "", "p50 ms", "p95 ms", "p99 ms", "mean ms")
	fmt.Printf("%-8s %9.2f %9.2f %9.2f %9.2f\n", "direct", dp.p50, dp.p95, dp.p99, dp.mean)
	fmt.Printf("%-8s %9.2f %9.2f %9.2f %9.2f\n", "proxy", pp.p50, pp.p95, pp.p99, pp.mean)
	fmt.Printf("%-8s %+9.2f %+9.2f %+9.2f %+9.2f\n", "added", pp.p50-dp.p50, pp.p95-dp.p95, pp.p99-dp.p99, pp.mean-dp.mean)
}
