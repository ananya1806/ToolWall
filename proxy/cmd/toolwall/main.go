// Command toolwall is a security proxy that sits between an AI agent and its
// MCP tool servers and decides whether each tool call may run.
//
// Layers (Phase 4), score cache (Phase 6), and failure handling (Phase 7):
// classifier failure modes and circuit breaker, safe upstream retries, a
// write-ahead decision log, /readyz, and draining on shutdown.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	_ "net/http/pprof" // served only with -pprof, on its own address
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ananya1806/ToolWall/proxy/internal/cache"
	"github.com/ananya1806/ToolWall/proxy/internal/decisionlog"
	"github.com/ananya1806/ToolWall/proxy/internal/guard"
	"github.com/ananya1806/ToolWall/proxy/internal/mcpproxy"
	"github.com/ananya1806/ToolWall/proxy/internal/policy"
	"github.com/ananya1806/ToolWall/proxy/internal/state"
	"github.com/ananya1806/ToolWall/proxy/internal/telemetry"
)

var version = "0.7.0-dev"

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", env("TOOLWALL_LISTEN", "127.0.0.1:8080"), "address to listen on")
	upstream := flag.String("upstream", env("TOOLWALL_UPSTREAM", "http://127.0.0.1:8001/mcp"), "upstream MCP server URL")
	otlp := flag.String("otlp", env("TOOLWALL_OTLP_ENDPOINT", "http://localhost:6006/v1/traces"), "OTLP/HTTP traces URL; empty disables tracing")
	project := flag.String("project", env("TOOLWALL_TRACE_PROJECT", "toolwall"), "Phoenix project name")
	capture := flag.Bool("capture-content", true, "record tool arguments and results on spans")
	layers := flag.String("layers", env("TOOLWALL_LAYERS", ""), "defense layers: comma list of classifier,taint,policy; \"all\"; empty = pass-through")
	onDetect := flag.String("on-detect", env("TOOLWALL_ON_DETECT", "flag"), "when the classifier flags a tool result: flag | withhold")
	approvals := flag.String("approvals", env("TOOLWALL_APPROVALS", "block"), "approval decisions without a human: block | allow")
	classifierURL := flag.String("classifier-url", env("TOOLWALL_CLASSIFIER_URL", "http://127.0.0.1:8010/classify"), "classifier service URL")
	policyFile := flag.String("policy", env("TOOLWALL_POLICY", ""), "Cedar policy file (default: embedded default.cedar)")
	cacheMode := flag.String("cache", env("TOOLWALL_CACHE", "none"), "classifier score cache: none | memory | valkey | tiered")
	cacheSize := flag.Int("cache-size", 10_000, "in-memory cache entries")
	cacheTTL := flag.Duration("cache-ttl", 24*time.Hour, "cache entry lifetime")
	valkeyAddr := flag.String("valkey-addr", env("TOOLWALL_VALKEY_ADDR", "127.0.0.1:6379"), "Valkey address for -cache valkey|tiered")
	threshold := flag.Float64("classifier-threshold", 0.05, "injection score at or above which a result is malicious (applied in the proxy when caching)")
	onFailure := flag.String("on-failure", env("TOOLWALL_ON_FAILURE", "degrade"), "when a tool result cannot be scanned: open | degrade | closed")
	classifyTimeout := flag.Duration("classify-timeout", 2*time.Second, "classifier call deadline")
	breakerN := flag.Int("breaker-threshold", 3, "consecutive classifier failures that open the circuit breaker")
	breakerCool := flag.Duration("breaker-cooldown", time.Second, "how long the breaker stays open before a probe")
	upstreamTimeout := flag.Duration("upstream-timeout", 30*time.Second, "deadline for the upstream's response headers")
	logPath := flag.String("decision-log", env("TOOLWALL_DECISION_LOG", ""), "write-ahead decision log file (JSONL); empty disables")
	logSync := flag.String("decision-log-sync", "fsync", "decision log durability: none (survives proxy crash) | fsync | full (survives power loss)")
	stateMode := flag.String("state", env("TOOLWALL_STATE", "local"), "session state: local (this instance) | valkey (shared across instances)")
	maxLocal := flag.Int("max-local-sessions", 10_000, "with -state valkey: sessions kept in memory; older ones are re-read from Valkey when used")
	pprofAddr := flag.String("pprof", "", "serve Go profiling on this address (e.g. 127.0.0.1:6060); empty disables")
	drain := flag.Duration("drain", 2*time.Second, "on shutdown, report not-ready for this long before closing")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("toolwall", version)
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	up, err := url.Parse(*upstream)
	if err != nil || up.Scheme == "" || up.Host == "" {
		log.Error("invalid -upstream", "value", *upstream)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tracer, shutdownTracing, err := telemetry.Setup(ctx, *otlp, "toolwall-proxy", *project, log)
	if err != nil {
		log.Error("tracing setup failed", "err", err)
		os.Exit(1)
	}

	opts := guardOptions{layers: *layers, onDetect: *onDetect, onFailure: *onFailure, approvals: *approvals,
		classifierURL: *classifierURL, policyFile: *policyFile, classifyTimeout: *classifyTimeout,
		breakerN: *breakerN, breakerCooldown: *breakerCool, maxLocal: *maxLocal,
		cache: cacheConfig{mode: *cacheMode, size: *cacheSize, ttl: *cacheTTL, valkey: *valkeyAddr, threshold: *threshold}}
	g, cached, breaker, err := buildGuard(opts)
	if err != nil {
		log.Error("guard setup failed", "err", err)
		os.Exit(2)
	}

	var shared *state.Valkey
	switch *stateMode {
	case "local":
	case "valkey":
		if g == nil {
			log.Error("-state valkey needs -layers")
			os.Exit(2)
		}
		shared = state.NewValkey(*valkeyAddr, 250*time.Millisecond)
		g.SetStore(shared)
		go janitor(ctx, shared, g.Config().SessionTTL, log)
	default:
		log.Error("-state must be local or valkey")
		os.Exit(2)
	}
	if *pprofAddr != "" {
		go func() { log.Info("pprof", "err", http.ListenAndServe(*pprofAddr, nil)) }()
	}

	var dlog *decisionlog.Log
	if *logPath != "" {
		var existing []decisionlog.Record
		var torn int
		dlog, existing, torn, err = decisionlog.Open(*logPath, decisionlog.SyncMode(*logSync))
		if err != nil {
			log.Error("decision log", "err", err)
			os.Exit(1)
		}
		restored := 0
		if shared == nil { // with shared state, sessions survive a restart intact
			restored = restoreSessions(g, existing)
		}
		log.Info("decision log open", "path", *logPath, "sync", *logSync, "records", len(existing),
			"torn_lines", torn, "sessions_marked_state_lost", restored)
	}

	stats := mcpproxy.NewStats(10_000)
	proxy := mcpproxy.New(mcpproxy.Config{
		Upstream: up, Tracer: tracer, Stats: stats, CaptureContent: *capture, Logger: log, Guard: g,
		DecisionLog: dlog,
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			ResponseHeaderTimeout: *upstreamTimeout,
			MaxIdleConns:          100, MaxIdleConnsPerHost: 100, IdleConnTimeout: 90 * time.Second,
		},
	})
	var draining atomic.Bool

	mux := http.NewServeMux()
	mux.Handle(up.Path, proxy)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	// /readyz: should a load balancer send traffic here? Not while draining,
	// not without the upstream, not if decisions cannot be logged. A dead
	// classifier makes the instance "degraded", not unready: the failure mode
	// keeps it safe, and every instance shares the same classifier anyway.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		checks := map[string]string{}
		ready := true
		if draining.Load() {
			checks["server"], ready = "draining", false
		}
		if c, err := net.DialTimeout("tcp", up.Host, 500*time.Millisecond); err != nil {
			checks["upstream"], ready = "down: "+err.Error(), false
		} else {
			c.Close()
			checks["upstream"] = "ok"
		}
		if breaker != nil {
			if st := breaker.Stats().State; st == "closed" {
				checks["classifier"] = "ok"
			} else {
				checks["classifier"] = "degraded (breaker " + st + "; on-failure " + *onFailure + ")"
			}
		}
		if dlog != nil {
			if dlog.Stats().Failures > 0 {
				checks["decision_log"] = "failing"
				ready = false
			} else {
				checks["decision_log"] = "ok"
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(map[string]any{"ready": ready, "checks": checks})
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			mcpproxy.Snapshot
			TraceExportErrors int64               `json:"trace_export_errors"`
			Layers            string              `json:"layers"`
			Guard             mcpproxy.GuardStats `json:"guard"`
			Cache             *guard.CacheStats   `json:"cache,omitempty"`
			Breaker           *guard.BreakerStats `json:"breaker,omitempty"`
			Retries           mcpproxy.RetryStats `json:"retries"`
			DecisionLog       *decisionlog.Stats  `json:"decision_log,omitempty"`
			State             *guard.StateStats   `json:"state,omitempty"`
		}{stats.Snapshot(), telemetry.ExportErrors(), *layers, proxy.GuardStats(), cacheStats(cached),
			breakerStats(breaker), proxy.RetryStats(), logStats(dlog), stateStats(g)})
	})
	mux.HandleFunc("POST /stats/reset", func(w http.ResponseWriter, _ *http.Request) {
		stats.Reset()
		w.WriteHeader(http.StatusNoContent)
	})

	// Streams (GET, server-sent events) stay open indefinitely, so a graceful
	// shutdown would wait on them forever. They are ended at shutdown; POSTs
	// (tool calls) in flight are left to finish.
	streams, endStreams := context.WithCancel(context.Background())
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == up.Path {
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			stopAfter := context.AfterFunc(streams, cancel)
			defer stopAfter()
			r = r.WithContext(ctx)
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Info("toolwall listening", "version", version, "listen", *listen, "path", up.Path,
			"upstream", up.String(), "otlp", *otlp, "layers", *layers, "on_detect", *onDetect, "approvals", *approvals, "cache", *cacheMode, "on_failure", *onFailure, "state", *stateMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	// Drain: fail /readyz first so a load balancer stops sending new work,
	// then let in-flight calls finish, then flush the decision log.
	log.Info("draining", "for", *drain)
	draining.Store(true)
	time.Sleep(*drain)
	endStreams()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		log.Warn("shutdown: in-flight requests cut off", "err", err)
		_ = srv.Close()
	}
	if dlog != nil {
		_ = dlog.Close()
	}
	// Flush buffered spans, but a down trace backend must not hold up shutdown.
	tctx, tcancel := context.WithTimeout(context.Background(), time.Second)
	defer tcancel()
	_ = shutdownTracing(tctx)
	log.Info("stopped")
}

// restoreSessions marks every session seen in the decision log within the
// session TTL as "state lost": its taint state died with the old process, so
// its writes need approval. Without this, a crash would launder a session:
// an agent that had read attacker text could write freely after a restart.
func restoreSessions(g *guard.Guard, recs []decisionlog.Record) int {
	if g == nil {
		return 0
	}
	cutoff := time.Now().Add(-g.Config().SessionTTL)
	seen := map[string]bool{}
	for _, r := range recs {
		if r.Time.After(cutoff) && !seen[r.Session] {
			seen[r.Session] = true
			g.MarkStateLost(r.Session)
		}
	}
	return len(seen)
}

func stateStats(g *guard.Guard) *guard.StateStats {
	if g == nil {
		return nil
	}
	s := g.StateStats()
	return &s
}

// janitor deletes shared sessions idle for longer than the session TTL.
// Session keys have no TTL of their own (see package state), so this is the
// only thing that removes them. Every instance runs it; deletes are idempotent.
func janitor(ctx context.Context, st *state.Valkey, ttl time.Duration, log *slog.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := st.Expire(ctx, ttl); err != nil {
				log.Warn("session janitor", "err", err)
			} else if n > 0 {
				log.Info("session janitor", "expired", n)
			}
		}
	}
}

func breakerStats(b *guard.Breaker) *guard.BreakerStats {
	if b == nil {
		return nil
	}
	s := b.Stats()
	return &s
}

func logStats(l *decisionlog.Log) *decisionlog.Stats {
	if l == nil {
		return nil
	}
	s := l.Stats()
	return &s
}

type cacheConfig struct {
	mode, valkey string
	size         int
	ttl          time.Duration
	threshold    float64
}

func cacheStats(c *guard.CachedClassifier) *guard.CacheStats {
	if c == nil {
		return nil
	}
	s := c.Stats()
	return &s
}

type guardOptions struct {
	layers, onDetect, onFailure, approvals, classifierURL, policyFile string
	classifyTimeout, breakerCooldown                                  time.Duration
	breakerN, maxLocal                                                int
	cache                                                             cacheConfig
}

// buildGuard turns the -layers flag into a Guard; empty means pass-through (nil).
// The classifier chain is cache → circuit breaker → HTTP: cached scores are
// served even while the classifier is down.
func buildGuard(o guardOptions) (*guard.Guard, *guard.CachedClassifier, *guard.Breaker, error) {
	if strings.TrimSpace(o.layers) == "" {
		return nil, nil, nil, nil
	}
	cfg := guard.DefaultConfig()
	cfg.Classifier, cfg.Taint, cfg.Policy = false, false, false
	for _, l := range strings.Split(o.layers, ",") {
		switch strings.TrimSpace(l) {
		case "all":
			cfg.Classifier, cfg.Taint, cfg.Policy = true, true, true
		case "classifier":
			cfg.Classifier = true
		case "taint":
			cfg.Taint = true
		case "policy":
			cfg.Policy = true
		default:
			return nil, nil, nil, fmt.Errorf("unknown layer %q (want classifier, taint, policy or all)", l)
		}
	}
	cfg.OnDetect, cfg.Approvals = guard.OnDetect(o.onDetect), guard.Approvals(o.approvals)
	cfg.OnFailure, cfg.ClassifyTimeout = guard.OnFailure(o.onFailure), o.classifyTimeout
	cfg.MaxLocalSessions = o.maxLocal

	var pol *policy.Engine
	if cfg.Policy {
		pol = policy.Default()
		if o.policyFile != "" {
			src, err := os.ReadFile(o.policyFile)
			if err != nil {
				return nil, nil, nil, err
			}
			if pol, err = policy.Load(o.policyFile, src); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	var clf guard.Classifier
	var cached *guard.CachedClassifier
	var breaker *guard.Breaker
	if cfg.Classifier {
		breaker = guard.NewBreaker(guard.NewHTTPClassifier(o.classifierURL), o.breakerN, o.breakerCooldown)
		clf = breaker
		cc := o.cache
		var tiers cache.Tiered
		switch cc.mode {
		case "none", "":
		case "memory":
			tiers.L1 = cache.NewMemory(cc.size, cc.ttl)
		case "valkey":
			tiers.L2 = cache.NewValkey(cc.valkey, cc.ttl, 100*time.Millisecond)
		case "tiered":
			tiers.L1 = cache.NewMemory(cc.size, cc.ttl)
			tiers.L2 = cache.NewValkey(cc.valkey, cc.ttl, 100*time.Millisecond)
		default:
			return nil, nil, nil, fmt.Errorf("unknown -cache %q (want none, memory, valkey or tiered)", cc.mode)
		}
		if tiers.L1 != nil || tiers.L2 != nil {
			cached = &guard.CachedClassifier{Inner: clf, Cache: &tiers, Threshold: cc.threshold,
				ModelID: guard.HealthzModelID(o.classifierURL)}
			clf = cached
		}
	}
	g, err := guard.New(cfg, pol, clf)
	return g, cached, breaker, err
}
