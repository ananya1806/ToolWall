// Package mcpproxy is ToolWall's MCP-aware reverse proxy for the Streamable
// HTTP transport. Phase 2: it forwards every message unchanged and records an
// OpenTelemetry span per request, with the proxy's own overhead separated from
// upstream time. Policy checks plug in here from Phase 4.
package mcpproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/ananya1806/ToolWall/proxy/internal/decisionlog"
	"github.com/ananya1806/ToolWall/proxy/internal/guard"
)

const (
	// MaxRequestBody matches the MCP Python SDK's default limit.
	MaxRequestBody = 4 << 20
	// maxCapture bounds how much of each response is kept for inspection.
	// Forwarding is never bounded; only the copy kept for spans is.
	maxCapture = 1 << 20
	// maxAttr bounds input/output text stored on spans.
	maxAttr = 4096
)

// Config configures a Proxy.
type Config struct {
	Upstream       *url.URL     // e.g. http://127.0.0.1:8001/mcp
	Tracer         trace.Tracer // required; use a no-op tracer to disable
	Stats          *Stats       // optional
	CaptureContent bool         // put tool arguments/results on spans
	Transport      http.RoundTripper
	Logger         *slog.Logger
	// Guard enforces ToolWall's defense layers. Nil means pure pass-through.
	Guard *guard.Guard
	// DecisionLog, if set, records every tools/call decision before it takes
	// effect; a decision that cannot be recorded is refused.
	DecisionLog *decisionlog.Log
}

// Proxy forwards MCP Streamable HTTP traffic to one upstream server.
type Proxy struct {
	cfg Config
	rp  *httputil.ReverseProxy
	gc  guardCounters
	rc  retryCounters
}

// New builds a Proxy.
func New(cfg Config) *Proxy {
	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	p := &Proxy{cfg: cfg}
	p.rp = &httputil.ReverseProxy{
		Rewrite:        p.rewrite,
		Transport:      timedTransport{base: &retryTransport{base: cfg.Transport, p: p}},
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.errorHandler,
		FlushInterval:  -1, // flush every write: SSE must not be buffered
	}
	return p
}

// exchange holds per-request state shared by the handler, transport and body wrappers.
type exchange struct {
	mu          sync.Mutex
	upstreamDur time.Duration
	status      int
	contentType string
	captured    bytes.Buffer
	truncated   bool
	err         error

	// set when the guard inspects this exchange
	retryable bool   // safe to send again (read-only); see retryTransport
	body      []byte // request body, to resend on retry

	guardMethod string // tools/call | tools/list
	tool        string
	session     string
	reqID       string
	span        trace.Span
}

type exchangeKey struct{}

func exchangeFrom(ctx context.Context) *exchange {
	ex, _ := ctx.Value(exchangeKey{}).(*exchange)
	return ex
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	var msgs []Message
	if r.Method == http.MethodPost {
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBody+1))
		r.Body.Close()
		if err != nil {
			http.Error(w, "error reading request body", http.StatusBadRequest)
			return
		}
		if len(body) > MaxRequestBody {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		// Unparseable bodies are still forwarded: the upstream owns the error.
		var perr error
		msgs, perr = ParseMessages(body)
		if p.cfg.Guard != nil {
			// With a guard, forward only what ToolWall could fully read: anything
			// it cannot parse, or parses differently from the server, is refused.
			if perr == nil {
				perr = CheckKeys(body)
			}
			if perr != nil {
				p.cfg.Logger.Warn("refused unreadable request", "err", perr)
				writeRPCError(w, nil, -32700, "ToolWall: request refused: "+perr.Error())
				return
			}
			if len(msgs) > 1 || bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
				writeRPCError(w, nil, -32600, "ToolWall: JSON-RPC batches are not supported; send one message per request")
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}

	parent := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
	ctx, span := p.cfg.Tracer.Start(parent, spanName(r.Method, msgs), trace.WithSpanKind(trace.SpanKindServer))
	defer span.End()
	p.annotateRequest(span, r, msgs)

	ex := &exchange{span: span}
	if len(msgs) == 1 && msgs[0].IsRequest() {
		ex.retryable, ex.body = p.retryable(msgs[0]), bodyOf(r)
	}
	if p.cfg.Guard != nil && len(msgs) == 1 && msgs[0].IsRequest() {
		if p.guardRequest(w, r, span, msgs[0], ex) {
			total := time.Since(start)
			if p.cfg.Stats != nil {
				p.cfg.Stats.Record(total, total) // answered locally: all of it is proxy time
			}
			span.SetAttributes(attribute.Float64("toolwall.overhead_ms", ms(total)))
			return
		}
	}
	ctx = context.WithValue(ctx, exchangeKey{}, ex)
	p.rp.ServeHTTP(w, r.WithContext(ctx))

	total := time.Since(start)
	ex.mu.Lock()
	upstream := ex.upstreamDur
	ex.mu.Unlock()
	overhead := total - upstream
	if p.cfg.Stats != nil && r.Method == http.MethodPost {
		p.cfg.Stats.Record(overhead, total)
	}
	span.SetAttributes(
		attribute.Float64("toolwall.overhead_ms", ms(overhead)),
		attribute.Float64("toolwall.upstream_ms", ms(upstream)),
	)
	p.annotateResponse(span, msgs, ex)
}

func (p *Proxy) rewrite(pr *httputil.ProxyRequest) {
	u := p.cfg.Upstream
	pr.Out.URL.Scheme = u.Scheme
	pr.Out.URL.Host = u.Host
	pr.Out.URL.Path = u.Path
	pr.Out.URL.RawPath = ""
	pr.Out.Host = u.Host
	pr.SetXForwarded()
	// Continue the trace into the upstream server.
	otel.GetTextMapPropagator().Inject(pr.Out.Context(), propagation.HeaderCarrier(pr.Out.Header))
}

func (p *Proxy) modifyResponse(resp *http.Response) error {
	ex := exchangeFrom(resp.Request.Context())
	if ex == nil {
		return nil
	}
	ex.mu.Lock()
	ex.status = resp.StatusCode
	ex.contentType = resp.Header.Get("Content-Type")
	ex.mu.Unlock()
	if p.cfg.Guard != nil && ex.guardMethod != "" && resp.StatusCode < 300 {
		if err := p.guardResponse(resp.Request.Context(), resp, ex, ex.span); err != nil {
			return err // ReverseProxy turns this into a 502 via errorHandler
		}
	}
	resp.Body = &captureBody{rc: resp.Body, ex: ex}
	return nil
}

func (p *Proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	if ex := exchangeFrom(r.Context()); ex != nil {
		ex.mu.Lock()
		ex.err = err
		ex.status = http.StatusBadGateway
		ex.mu.Unlock()
	}
	p.cfg.Logger.Warn("upstream error", "err", err)
	http.Error(w, "upstream MCP server unavailable", http.StatusBadGateway)
}

// ---------------------------------------------------------------- spans

func spanName(method string, msgs []Message) string {
	switch {
	case len(msgs) == 1 && msgs[0].Method == "tools/call":
		var p ToolCallParams
		_ = json.Unmarshal(msgs[0].Params, &p)
		return "tools/call " + p.Name
	case len(msgs) == 1 && msgs[0].Method != "":
		return msgs[0].Method
	case len(msgs) > 1:
		return "mcp batch"
	default:
		return "mcp " + method
	}
}

func (p *Proxy) annotateRequest(span trace.Span, r *http.Request, msgs []Message) {
	span.SetAttributes(
		attribute.String("http.request.method", r.Method),
		attribute.String("network.protocol.name", "http"),
	)
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		span.SetAttributes(attribute.String("mcp.session.id", sid))
	}
	if len(msgs) != 1 {
		span.SetAttributes(attribute.Int("mcp.batch.size", len(msgs)))
		return
	}
	m := msgs[0]
	span.SetAttributes(attribute.String("mcp.method.name", m.Method))
	if id := m.IDString(); id != "" {
		span.SetAttributes(attribute.String("jsonrpc.request.id", id))
	}
	if m.Method != "tools/call" {
		span.SetAttributes(attribute.String("openinference.span.kind", "CHAIN"))
		return
	}
	var tc ToolCallParams
	_ = json.Unmarshal(m.Params, &tc)
	span.SetAttributes(
		// OpenTelemetry GenAI / MCP semantic conventions
		attribute.String("gen_ai.operation.name", "execute_tool"),
		attribute.String("gen_ai.tool.name", tc.Name),
		// OpenInference attributes, so Phoenix renders this as a tool span
		attribute.String("openinference.span.kind", "TOOL"),
		attribute.String("tool.name", tc.Name),
	)
	if p.cfg.CaptureContent {
		span.SetAttributes(
			attribute.String("input.value", truncate(string(tc.Arguments), maxAttr)),
			attribute.String("input.mime_type", "application/json"),
		)
	}
}

func (p *Proxy) annotateResponse(span trace.Span, req []Message, ex *exchange) {
	ex.mu.Lock()
	defer ex.mu.Unlock()

	span.SetAttributes(
		attribute.Int("http.response.status_code", ex.status),
		attribute.Int("toolwall.response_bytes_captured", ex.captured.Len()),
		attribute.Bool("toolwall.response_truncated", ex.truncated),
	)
	if ex.err != nil {
		span.RecordError(ex.err)
		span.SetStatus(codes.Error, "upstream unavailable")
		return
	}
	if ex.status >= 400 {
		span.SetStatus(codes.Error, fmt.Sprintf("HTTP %d", ex.status))
	}
	if len(req) != 1 || !req[0].IsRequest() {
		return
	}

	// Find the response matching our request id (an SSE stream may also carry
	// notifications or progress messages before it).
	for _, m := range ParseResponse(ex.contentType, ex.captured.Bytes()) {
		if m.IDString() != req[0].IDString() || m.Method != "" {
			continue
		}
		if m.Error != nil {
			span.SetAttributes(attribute.Int("rpc.jsonrpc.error_code", m.Error.Code))
			span.SetStatus(codes.Error, m.Error.Message)
			return
		}
		if req[0].Method == "tools/call" {
			var res CallToolResult
			if json.Unmarshal(m.Result, &res) == nil {
				span.SetAttributes(attribute.Bool("mcp.tool.is_error", res.IsError))
				if res.IsError {
					span.SetStatus(codes.Error, "tool returned isError")
				}
				if p.cfg.CaptureContent {
					span.SetAttributes(
						attribute.String("output.value", truncate(res.Text(), maxAttr)),
						attribute.String("output.mime_type", "text/plain"),
					)
				}
			}
		}
		return
	}
}

// ---------------------------------------------------------------- timing + capture

// timedTransport measures upstream time: from sending the request until the
// response body is fully read or closed.
type timedTransport struct{ base http.RoundTripper }

func (t timedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ex := exchangeFrom(req.Context())
	start := time.Now()
	resp, err := t.base.RoundTrip(req)
	if ex == nil {
		return resp, err
	}
	if err != nil {
		ex.mu.Lock()
		ex.upstreamDur = time.Since(start)
		ex.mu.Unlock()
		return resp, err
	}
	resp.Body = &timedBody{rc: resp.Body, done: func() {
		ex.mu.Lock()
		ex.upstreamDur = time.Since(start)
		ex.mu.Unlock()
	}}
	return resp, nil
}

type timedBody struct {
	rc   io.ReadCloser
	done func()
	once sync.Once
}

func (b *timedBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if err != nil {
		b.once.Do(b.done)
	}
	return n, err
}

func (b *timedBody) Close() error {
	b.once.Do(b.done)
	return b.rc.Close()
}

// captureBody keeps a bounded copy of the response as it streams through.
type captureBody struct {
	rc io.ReadCloser
	ex *exchange
}

func (b *captureBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		b.ex.mu.Lock()
		if room := maxCapture - b.ex.captured.Len(); room > 0 {
			b.ex.captured.Write(p[:min(n, room)])
			if n > room {
				b.ex.truncated = true
			}
		} else {
			b.ex.truncated = true
		}
		b.ex.mu.Unlock()
	}
	return n, err
}

func (b *captureBody) Close() error { return b.rc.Close() }

// ---------------------------------------------------------------- helpers

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8Start(s[cut]) {
		cut-- // don't split a UTF-8 sequence
	}
	return s[:cut] + "…[truncated]"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
