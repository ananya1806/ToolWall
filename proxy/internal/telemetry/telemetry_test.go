package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A collector that rejects spans (e.g. Phoenix with auth on) must show up as
// export errors, not as silence.
func TestRejectedExportIsCounted(t *testing.T) {
	var hits atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer collector.Close()

	before := ExportErrors()
	tracer, shutdown, err := Setup(context.Background(), collector.URL+"/v1/traces", "test", "test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	_, span := tracer.Start(context.Background(), "tools/call x")
	span.End()

	// The batcher exports on its 2 s timer; errors from that path reach the handler.
	deadline := time.Now().Add(6 * time.Second)
	for ExportErrors() == before && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	_ = shutdown(context.Background())

	if hits.Load() == 0 {
		t.Fatal("collector never received an export attempt")
	}
	if ExportErrors() == before {
		t.Fatal("401 from collector was not counted as an export error")
	}
}

func TestEmptyEndpointIsNoop(t *testing.T) {
	tracer, shutdown, err := Setup(context.Background(), "", "test", "test", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	_, span := tracer.Start(context.Background(), "x")
	if span.SpanContext().IsValid() {
		t.Error("no-op tracer should produce invalid span contexts")
	}
	span.End()
	if err := shutdown(context.Background()); err != nil {
		t.Error(err)
	}
}
