package mcpproxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

const callBalance = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_balance","arguments":{}}}`

// setup returns a proxy in front of upstream, and the span recorder it writes to.
func setup(t *testing.T, upstream http.Handler) (*httptest.Server, *tracetest.SpanRecorder, *Stats) {
	t.Helper()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL + "/mcp")

	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	stats := NewStats(100)
	p := New(Config{Upstream: u, Tracer: tp.Tracer("test"), Stats: stats, CaptureContent: true})

	mux := http.NewServeMux()
	mux.Handle("/mcp", p)
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	return front, rec, stats
}

func post(t *testing.T, url, body string, hdr map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func attrs(s sdktrace.ReadOnlySpan) map[attribute.Key]attribute.Value {
	m := map[attribute.Key]attribute.Value{}
	for _, kv := range s.Attributes() {
		m[kv.Key] = kv.Value
	}
	return m
}

func onlySpan(t *testing.T, rec *tracetest.SpanRecorder) sdktrace.ReadOnlySpan {
	t.Helper()
	// The client can finish reading the response a moment before the handler
	// returns and ends the span, so wait briefly for it.
	var spans []sdktrace.ReadOnlySpan
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if spans = rec.Ended(); len(spans) > 0 {
			break
		}
	}
	if len(spans) != 1 {
		t.Fatalf("want 1 span, got %d", len(spans))
	}
	return spans[0]
}

func TestJSONPassThrough(t *testing.T) {
	const respBody = `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"{\"balance\": 8420.55}"}],"isError":false}}`
	var gotBody, gotSession, gotPath string
	front, rec, stats := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody, gotSession, gotPath = string(b), r.Header.Get("Mcp-Session-Id"), r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "sess-1")
		io.WriteString(w, respBody)
	}))

	resp := post(t, front.URL, callBalance, map[string]string{"Mcp-Session-Id": "sess-1"})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if gotBody != callBalance {
		t.Errorf("upstream got %q, want request forwarded unchanged", gotBody)
	}
	if gotPath != "/mcp" {
		t.Errorf("upstream path = %q, want /mcp (no path doubling)", gotPath)
	}
	if gotSession != "sess-1" || resp.Header.Get("Mcp-Session-Id") != "sess-1" {
		t.Errorf("session header not passed through both ways")
	}
	if string(body) != respBody {
		t.Errorf("client got %q, want response forwarded unchanged", body)
	}

	s := onlySpan(t, rec)
	if s.Name() != "tools/call get_balance" {
		t.Errorf("span name = %q", s.Name())
	}
	a := attrs(s)
	for k, want := range map[attribute.Key]string{
		"mcp.method.name": "tools/call", "gen_ai.tool.name": "get_balance", "jsonrpc.request.id": "7",
		"mcp.session.id": "sess-1", "openinference.span.kind": "TOOL", "output.value": `{"balance": 8420.55}`,
	} {
		if got := a[k].AsString(); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if a["mcp.tool.is_error"].AsBool() {
		t.Error("mcp.tool.is_error should be false")
	}
	if s.Status().Code == codes.Error {
		t.Error("span should not be an error")
	}
	if stats.Snapshot().Requests != 1 {
		t.Error("stats did not record the request")
	}
}

func TestSSEPassThroughFindsMatchingResponse(t *testing.T) {
	// A progress notification arrives before the response; the span must use the response.
	sse := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n" +
		"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"done\"}],\"isError\":false}}\n\n"
	front, rec, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		for _, ev := range strings.SplitAfter(sse, "\n\n") {
			io.WriteString(w, ev)
			f.Flush()
			time.Sleep(5 * time.Millisecond)
		}
	}))

	resp := post(t, front.URL, callBalance, nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != sse {
		t.Errorf("SSE body altered:\n%q\nwant\n%q", body, sse)
	}
	if got := attrs(onlySpan(t, rec))["output.value"].AsString(); got != "done" {
		t.Errorf("output.value = %q, want %q", got, "done")
	}
}

func TestSSEIsStreamedNotBuffered(t *testing.T) {
	release := make(chan struct{})
	front, _, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		w.(http.Flusher).Flush()
		<-release // hold the stream open
		io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n")
	}))
	defer close(release)

	resp := post(t, front.URL, callBalance, nil)
	defer resp.Body.Close()
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 256)
		n, _ := resp.Body.Read(buf)
		got <- string(buf[:n])
	}()
	select {
	case first := <-got:
		if !strings.Contains(first, "notifications/progress") {
			t.Errorf("first chunk = %q", first)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first SSE event not delivered while stream still open: proxy is buffering")
	}
}

func TestToolErrorMarksSpan(t *testing.T) {
	front, rec, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"boom"}],"isError":true}}`)
	}))
	post(t, front.URL, callBalance, nil).Body.Close()
	s := onlySpan(t, rec)
	if s.Status().Code != codes.Error || !attrs(s)["mcp.tool.is_error"].AsBool() {
		t.Errorf("tool isError not reflected on span: status=%v", s.Status())
	}
}

func TestJSONRPCErrorMarksSpan(t *testing.T) {
	front, rec, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Unknown tool"}}`)
	}))
	post(t, front.URL, callBalance, nil).Body.Close()
	s := onlySpan(t, rec)
	if s.Status().Code != codes.Error || attrs(s)["rpc.jsonrpc.error_code"].AsInt64() != -32602 {
		t.Errorf("JSON-RPC error not on span: %v %v", s.Status(), attrs(s)["rpc.jsonrpc.error_code"])
	}
}

func TestUpstreamDownReturns502(t *testing.T) {
	front, rec, _ := setup(t, http.NotFoundHandler())
	// Point a second proxy at a closed port.
	u, _ := url.Parse("http://127.0.0.1:1/mcp")
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	p := New(Config{Upstream: u, Tracer: tp.Tracer("test")})
	front.Config.Handler = p

	resp := post(t, front.URL, callBalance, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
	if s := onlySpan(t, rec); s.Status().Code != codes.Error {
		t.Error("span should be an error when upstream is down")
	}
}

func TestOversizedRequestRejected(t *testing.T) {
	called := false
	front, _, _ := setup(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	big := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":"` +
		strings.Repeat("A", MaxRequestBody) + `"}}}`
	resp := post(t, front.URL, big, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge || called {
		t.Errorf("status = %d, upstream called = %v; want 413 and not called", resp.StatusCode, called)
	}
}

func TestTraceContextPropagatesUpstream(t *testing.T) {
	var traceparent string
	front, rec, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traceparent = r.Header.Get("Traceparent")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`)
	}))
	// Incoming request carries a parent trace from the agent.
	const parentTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
	post(t, front.URL, callBalance, map[string]string{
		"Traceparent": "00-" + parentTrace + "-00f067aa0ba902b7-01",
	}).Body.Close()

	s := onlySpan(t, rec)
	if s.SpanContext().TraceID().String() != parentTrace {
		t.Errorf("proxy span did not join the agent's trace: %s", s.SpanContext().TraceID())
	}
	if !strings.Contains(traceparent, parentTrace) || !strings.Contains(traceparent, s.SpanContext().SpanID().String()) {
		t.Errorf("upstream traceparent %q should carry the trace and the proxy span as parent", traceparent)
	}
}

func TestNotificationGets202AndNoOutput(t *testing.T) {
	front, rec, _ := setup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	resp := post(t, front.URL, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if s := onlySpan(t, rec); s.Name() != "notifications/initialized" {
		t.Errorf("span name = %q", s.Name())
	}
}

func TestParseResponseMultilineSSEData(t *testing.T) {
	body := []byte("data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"result\":{}}\n\n")
	msgs := ParseResponse("text/event-stream; charset=utf-8", body)
	if len(msgs) != 1 || msgs[0].IDString() != "1" {
		t.Fatalf("got %+v", msgs)
	}
}

func TestParseResponseSkipsBrokenEvents(t *testing.T) {
	body := []byte("data: {not json\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n")
	if msgs := ParseResponse("text/event-stream", body); len(msgs) != 1 {
		t.Fatalf("want the one valid event, got %d", len(msgs))
	}
}

func TestStatsPercentiles(t *testing.T) {
	s := NewStats(1000)
	for i := 1; i <= 100; i++ {
		s.Record(time.Duration(i)*time.Millisecond, time.Duration(i)*time.Millisecond)
	}
	snap := s.Snapshot()
	if snap.Overhead.P50 != 51 || snap.Overhead.P95 != 95 || snap.Overhead.P99 != 99 || snap.Overhead.Max != 100 {
		t.Errorf("percentiles = %+v", snap.Overhead)
	}
	s.Reset()
	if s.Snapshot().Samples != 0 {
		t.Error("reset did not clear samples")
	}
}

func TestTruncateKeepsUTF8Valid(t *testing.T) {
	s := strings.Repeat("é", 10) // 2 bytes each
	out := truncate(s, 5)
	if !bytes.HasPrefix([]byte(out), []byte("éé")) || strings.ContainsRune(out[:4], '�') {
		t.Errorf("bad truncation %q", out)
	}
}
