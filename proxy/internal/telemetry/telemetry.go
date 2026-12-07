// Package telemetry wires OpenTelemetry tracing to an OTLP/HTTP endpoint
// (Arize Phoenix locally).
package telemetry

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

var (
	exportErrors  atomic.Int64
	lastLoggedErr atomic.Int64 // unix nanos
)

// ExportErrors returns how many OpenTelemetry errors (mostly failed span
// exports) have occurred since start.
func ExportErrors() int64 { return exportErrors.Load() }

// errorHandler makes export failures visible. Without it the SDK drops spans
// quietly: e.g. a 401 from the collector looks exactly like "no traffic".
// Logs at most once per 30 s so a down collector cannot flood the log.
type errorHandler struct{ log *slog.Logger }

func (h errorHandler) Handle(err error) {
	exportErrors.Add(1)
	now := time.Now().UnixNano()
	last := lastLoggedErr.Load()
	if now-last < int64(30*time.Second) || !lastLoggedErr.CompareAndSwap(last, now) {
		return
	}
	h.log.Warn("tracing error (spans may be dropped; further errors suppressed for 30s)",
		"err", err, "total_errors", exportErrors.Load())
}

// Setup installs a global tracer provider exporting to endpoint (a full
// OTLP/HTTP traces URL, e.g. http://localhost:6006/v1/traces). An empty
// endpoint installs a no-op tracer. The returned shutdown flushes spans.
func Setup(ctx context.Context, endpoint, service, project string, log *slog.Logger) (trace.Tracer, func(context.Context) error, error) {
	otel.SetErrorHandler(errorHandler{log: log})
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{}))

	if endpoint == "" {
		return noop.NewTracerProvider().Tracer(service), func(context.Context) error { return nil }, nil
	}

	exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(endpoint))
	if err != nil {
		return nil, nil, err
	}
	res := resource.NewSchemaless(
		attribute.String("service.name", service),
		// Phoenix groups traces into projects by this attribute.
		attribute.String("openinference.project.name", project),
	)
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp, sdktrace.WithBatchTimeout(2*time.Second)),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	return tp.Tracer(service), tp.Shutdown, nil
}
