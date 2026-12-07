// Command toolwall is a security proxy that sits between an AI agent and its
// MCP tool servers and decides whether each tool call may run.
//
// Phase 2: transparent pass-through with tracing and overhead measurement.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ananya1806/ToolWall/proxy/internal/guard"
	"github.com/ananya1806/ToolWall/proxy/internal/mcpproxy"
	"github.com/ananya1806/ToolWall/proxy/internal/policy"
	"github.com/ananya1806/ToolWall/proxy/internal/telemetry"
)

var version = "0.4.0-dev"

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

	g, err := buildGuard(*layers, *onDetect, *approvals, *classifierURL, *policyFile)
	if err != nil {
		log.Error("guard setup failed", "err", err)
		os.Exit(2)
	}

	stats := mcpproxy.NewStats(10_000)
	proxy := mcpproxy.New(mcpproxy.Config{
		Upstream: up, Tracer: tracer, Stats: stats, CaptureContent: *capture, Logger: log, Guard: g,
		Transport: &http.Transport{
			MaxIdleConns: 100, MaxIdleConnsPerHost: 100, IdleConnTimeout: 90 * time.Second,
		},
	})

	mux := http.NewServeMux()
	mux.Handle(up.Path, proxy)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			mcpproxy.Snapshot
			TraceExportErrors int64               `json:"trace_export_errors"`
			Layers            string              `json:"layers"`
			Guard             mcpproxy.GuardStats `json:"guard"`
		}{stats.Snapshot(), telemetry.ExportErrors(), *layers, proxy.GuardStats()})
	})
	mux.HandleFunc("POST /stats/reset", func(w http.ResponseWriter, _ *http.Request) {
		stats.Reset()
		w.WriteHeader(http.StatusNoContent)
	})

	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Info("toolwall listening", "version", version, "listen", *listen, "path", up.Path,
			"upstream", up.String(), "otlp", *otlp, "layers", *layers, "on_detect", *onDetect, "approvals", *approvals)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	_ = shutdownTracing(sctx) // flush buffered spans
}

// buildGuard turns the -layers flag into a Guard; empty means pass-through (nil).
func buildGuard(layers, onDetect, approvals, classifierURL, policyFile string) (*guard.Guard, error) {
	if strings.TrimSpace(layers) == "" {
		return nil, nil
	}
	cfg := guard.DefaultConfig()
	cfg.Classifier, cfg.Taint, cfg.Policy = false, false, false
	for _, l := range strings.Split(layers, ",") {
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
			return nil, fmt.Errorf("unknown layer %q (want classifier, taint, policy or all)", l)
		}
	}
	cfg.OnDetect, cfg.Approvals = guard.OnDetect(onDetect), guard.Approvals(approvals)

	var pol *policy.Engine
	if cfg.Policy {
		pol = policy.Default()
		if policyFile != "" {
			src, err := os.ReadFile(policyFile)
			if err != nil {
				return nil, err
			}
			if pol, err = policy.Load(policyFile, src); err != nil {
				return nil, err
			}
		}
	}
	var clf guard.Classifier
	if cfg.Classifier {
		clf = guard.NewHTTPClassifier(classifierURL)
	}
	return guard.New(cfg, pol, clf)
}
