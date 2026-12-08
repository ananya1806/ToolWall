// Command faultproxy sits in front of a dependency (the MCP server, the
// classifier) and injects failures on command, for ToolWall's chaos tests.
//
//	faultproxy -listen 127.0.0.1:8095 -target http://127.0.0.1:8002
//
// Control (on the same port):
//
//	POST /_fault?mode=pass                        forward normally
//	POST /_fault?mode=down                        drop the connection (no response)
//	POST /_fault?mode=hang                        never answer (until the caller gives up)
//	POST /_fault?mode=error&rate=0.2              answer 503 to 20% of requests
//	POST /_fault?mode=slow&delay=1.5s&rate=1      add latency
//	GET  /_fault                                  current mode and counters
//
// Faults are random per request with a fixed seed (-seed), so a run can be
// repeated.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"time"
)

type state struct {
	mu       sync.Mutex
	mode     string
	rate     float64
	delay    time.Duration
	rng      *rand.Rand
	total    int64
	injected int64
}

func (s *state) pick() (string, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	if s.mode == "pass" || s.rng.Float64() >= s.rate {
		return "pass", 0
	}
	s.injected++
	return s.mode, s.delay
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8095", "address")
	target := flag.String("target", "", "upstream base URL")
	seed := flag.Uint64("seed", 7, "random seed")
	onlyCalls := flag.Bool("only-tools-call", false, "inject faults only into MCP tools/call requests")
	flag.Parse()
	u, err := url.Parse(*target)
	if err != nil || u.Host == "" {
		log.Fatal("-target required")
	}
	st := &state{mode: "pass", rate: 1, rng: rand.New(rand.NewPCG(*seed, *seed))}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.FlushInterval = -1

	mux := http.NewServeMux()
	mux.HandleFunc("/_fault", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			q := r.URL.Query()
			st.mu.Lock()
			st.mode, st.rate, st.delay = q.Get("mode"), 1, 0
			if v, err := strconv.ParseFloat(q.Get("rate"), 64); err == nil {
				st.rate = v
			}
			if v, err := time.ParseDuration(q.Get("delay")); err == nil {
				st.delay = v
			}
			if st.mode == "" {
				st.mode = "pass"
			}
			st.mu.Unlock()
			log.Printf("fault mode=%s rate=%.2f delay=%s", st.mode, st.rate, st.delay)
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"mode": st.mode, "rate": st.rate, "delay": st.delay.String(),
			"requests": st.total, "injected": st.injected})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if *onlyCalls {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if !bytes.Contains(body, []byte(`"tools/call"`)) {
				rp.ServeHTTP(w, r)
				return
			}
		}
		mode, delay := st.pick()
		switch mode {
		case "down":
			if hj, ok := w.(http.Hijacker); ok {
				if c, _, err := hj.Hijack(); err == nil {
					c.Close()
					return
				}
			}
			panic(http.ErrAbortHandler)
		case "hang":
			<-r.Context().Done()
			return
		case "error":
			http.Error(w, "injected fault", http.StatusServiceUnavailable)
			return
		case "slow":
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		rp.ServeHTTP(w, r)
	})
	log.Printf("faultproxy %s -> %s", *listen, u)
	log.Fatal(http.ListenAndServe(*listen, mux))
}
