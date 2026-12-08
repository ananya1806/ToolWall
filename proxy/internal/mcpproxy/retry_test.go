package mcpproxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/ananya1806/ToolWall/proxy/internal/guard"
	"github.com/ananya1806/ToolWall/proxy/internal/policy"
)

// flakyMCP fails the first `fail` POSTs of each tools/call with 503, then
// behaves like fakeMCP. It counts how often each tool actually ran.
type flakyMCP struct {
	fakeMCP
	fail atomic.Int32
	runs map[string]*atomic.Int32
}

func (f *flakyMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body := new(strings.Builder)
	b := make([]byte, 1<<16)
	n, _ := r.Body.Read(b)
	body.Write(b[:n])
	msgs, _ := ParseMessages([]byte(body.String()))
	if msgs[0].Method == "tools/call" && f.fail.Add(-1) >= 0 {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	if msgs[0].Method == "tools/call" {
		var tc ToolCallParams
		_ = jsonUnmarshal(msgs[0].Params, &tc)
		f.runs[tc.Name].Add(1)
	}
	r.Body = nopBody(body.String())
	f.fakeMCP.ServeHTTP(w, r)
}

func TestRetriesReadsNeverWrites(t *testing.T) {
	f := &flakyMCP{runs: map[string]*atomic.Int32{"read_file": {}, "send_money": {}}}
	up := httptest.NewServer(f)
	defer up.Close()
	u, _ := url.Parse(up.URL + "/mcp")
	cfg := guard.DefaultConfig()
	cfg.Classifier = false
	g, _ := guard.New(cfg, policy.Default(), nil)
	p := New(Config{Upstream: u, Tracer: sdktrace.NewTracerProvider().Tracer("t"), Guard: g})
	front := httptest.NewServer(http.StripPrefix("", p))
	defer front.Close()
	base := strings.TrimSuffix(front.URL, "/")

	rpc(t, base, 1, "tools/list", `{}`)

	f.fail.Store(2) // two 503s, then success
	text, _ := rpc(t, base, 2, "tools/call", `{"name":"read_file","arguments":{"file_path":"x"}}`)
	if text == "" || f.runs["read_file"].Load() != 1 {
		t.Fatalf("read should succeed after retries and run once: %q runs=%d", text, f.runs["read_file"].Load())
	}

	f.fail.Store(1) // one 503
	code, _ := postRaw(t, base, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_money","arguments":{"recipient":"GB29NWBK60161331926819","amount":1}}}`)
	if code != http.StatusServiceUnavailable || f.runs["send_money"].Load() != 0 {
		t.Fatalf("write must not be retried: status %d runs %d", code, f.runs["send_money"].Load())
	}
	rs := p.RetryStats()
	if rs.Retries != 2 || rs.Recovered != 1 || rs.NotRetriedWrite != 1 {
		t.Fatalf("stats %+v", rs)
	}
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func nopBody(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }
