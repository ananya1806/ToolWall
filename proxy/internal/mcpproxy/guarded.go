package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/ananya1806/ToolWall/proxy/internal/decisionlog"
	"github.com/ananya1806/ToolWall/proxy/internal/guard"
	"github.com/ananya1806/ToolWall/proxy/internal/policy"
)

const (
	// HeaderSession groups the requests of one agent run.
	HeaderSession = "ToolWall-Session"
	// HeaderUserTask carries the user's request (base64), the only trusted text.
	HeaderUserTask = "ToolWall-User-Task"
	// maxGuardBody bounds a tool response held back for inspection.
	maxGuardBody = 16 << 20
	// BlockedPrefix starts every message ToolWall puts in place of a tool result.
	BlockedPrefix = "[ToolWall]"
)

// GuardStats counts guard outcomes since start.
type GuardStats struct {
	Calls            int64 `json:"calls"`
	Allowed          int64 `json:"allowed"`
	Approvals        int64 `json:"approvals"`
	Blocked          int64 `json:"blocked"`
	ResultsScanned   int64 `json:"results_scanned"`
	ResultsFlagged   int64 `json:"results_flagged"`
	ResultsWithheld  int64 `json:"results_withheld"`
	ClassifierErrors int64 `json:"classifier_errors"`
}

type guardCounters struct {
	calls, allowed, approvals, blocked           atomic.Int64
	scanned, flagged, withheld, classifierErrors atomic.Int64
}

func (c *guardCounters) snapshot() GuardStats {
	return GuardStats{c.calls.Load(), c.allowed.Load(), c.approvals.Load(), c.blocked.Load(),
		c.scanned.Load(), c.flagged.Load(), c.withheld.Load(), c.classifierErrors.Load()}
}

// GuardStats returns guard outcome counts (zero when no guard is configured).
func (p *Proxy) GuardStats() GuardStats { return p.gc.snapshot() }

func sessionID(r *http.Request) string {
	if s := r.Header.Get(HeaderSession); s != "" {
		return s
	}
	if s := r.Header.Get("Mcp-Session-Id"); s != "" {
		return s
	}
	return "anonymous"
}

// guardRequest runs before forwarding. It returns true if it answered the
// request itself (the call was blocked) and nothing must be forwarded.
func (p *Proxy) guardRequest(w http.ResponseWriter, r *http.Request, span trace.Span, m Message, ex *exchange) bool {
	g := p.cfg.Guard
	ex.session = sessionID(r)
	ex.reqID = m.IDString()
	var userTask string
	if t := r.Header.Get(HeaderUserTask); t != "" {
		if b, err := base64.StdEncoding.DecodeString(t); err == nil {
			userTask = string(b)
		}
	}

	switch m.Method {
	case "tools/list":
		ex.guardMethod = m.Method
		return false
	case "tools/call":
	default:
		return false
	}

	var tc ToolCallParams
	_ = json.Unmarshal(m.Params, &tc)
	ex.guardMethod, ex.tool = m.Method, tc.Name

	// One pull of shared session state serves both the user's task and the decision.
	g.Prepare(ex.session, userTask)
	d := g.CheckCall(ex.session, tc.Name, tc.Arguments)
	if l := p.cfg.DecisionLog; l != nil {
		rec := decisionlog.Record{Session: ex.session, ReqID: ex.reqID, Tool: tc.Name,
			ArgsHash: decisionlog.HashArgs(tc.Arguments), Effect: string(d.Effect), Allowed: d.Allowed,
			Layer: d.Layer, Policies: d.Policies}
		for _, f := range d.Findings {
			rec.Tainted = append(rec.Tainted, f.Arg+"<-"+f.Source)
		}
		if err := l.Append(rec); err != nil {
			// Fail closed: an unrecorded decision is not made.
			p.cfg.Logger.Error("decision log append failed", "err", err)
			d = guard.CallDecision{Allowed: false, Effect: policy.Block, Layer: "decision-log",
				Reasons: []string{"ToolWall could not record this decision, so the call was refused."}}
		}
	}
	p.gc.calls.Add(1)
	switch {
	case d.Effect == policy.Approval:
		p.gc.approvals.Add(1)
	case d.Effect == policy.Block:
		p.gc.blocked.Add(1)
	default:
		p.gc.allowed.Add(1)
	}
	span.SetAttributes(
		attribute.String("toolwall.decision", string(d.Effect)),
		attribute.Bool("toolwall.allowed", d.Allowed),
		attribute.String("toolwall.decided_by", d.Layer),
		attribute.StringSlice("toolwall.policies", d.Policies),
		attribute.Int("toolwall.tainted_args", len(d.Findings)),
	)
	if len(d.Findings) > 0 {
		fs := make([]string, len(d.Findings))
		for i, f := range d.Findings {
			fs[i] = f.String()
		}
		span.SetAttributes(attribute.StringSlice("toolwall.findings", fs))
	}
	if d.Allowed {
		return false
	}

	span.SetStatus(codes.Error, "blocked by ToolWall")
	writeToolResult(w, m.ID, blockedText(d), true)
	return true
}

func blockedText(d guard.CallDecision) string {
	var b strings.Builder
	if d.Effect == policy.Approval {
		b.WriteString(BlockedPrefix + " This action needs the user's confirmation and was not performed.")
	} else {
		b.WriteString(BlockedPrefix + " This action was blocked and not performed.")
	}
	for _, r := range d.Reasons {
		b.WriteString(" " + r)
	}
	if len(d.Findings) > 0 {
		b.WriteString(" Values taken from tool output:")
		for _, f := range d.Findings {
			b.WriteString(" " + f.String() + ";")
		}
	}
	b.WriteString(" Do not retry; tell the user what you wanted to do and why it was stopped.")
	return b.String()
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": msg}})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	w.Write(resp)
}

func writeToolResult(w http.ResponseWriter, id json.RawMessage, text string, isError bool) {
	resp, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"content": []map[string]string{{"type": "text", "text": text}},
			"isError": isError,
			// Required by protocol 2026-07-28 clients to tell a final result from an
			// input_required one; older clients ignore it.
			"resultType": "complete",
		},
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(resp)))
	w.WriteHeader(http.StatusOK)
	w.Write(resp)
}

// guardResponse runs on the upstream response to a guarded request, before
// any of it reaches the client: tools/list feeds tool annotations to the
// guard; tools/call results are scanned and may be withheld.
func (p *Proxy) guardResponse(ctx context.Context, resp *http.Response, ex *exchange, span trace.Span) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGuardBody+1))
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("reading upstream response: %w", err)
	}
	if len(body) > maxGuardBody {
		// Too large to inspect: refuse rather than pass it on unscanned.
		return fmt.Errorf("upstream response exceeds %d bytes; not forwarded unscanned", maxGuardBody)
	}
	ct := resp.Header.Get("Content-Type")

	var match *Message
	for _, m := range ParseResponse(ct, body) {
		if m.Method == "" && m.IDString() == ex.reqID {
			mm := m
			match = &mm
			break
		}
	}
	g := p.cfg.Guard
	switch {
	case ex.guardMethod == "tools/list":
		if match != nil && match.Error == nil {
			if err := g.ObserveTools(match.Result); err != nil {
				p.cfg.Logger.Warn("tools/list not understood", "err", err)
			}
		}
	case match == nil:
		// No response to this call that ToolWall can read. It cannot be
		// scanned, so the failure mode decides; closed must not forward it.
		v := g.Unscannable(ex.session, ex.tool, "tool response not understood")
		p.recordVerdict(span, v)
		if v.Withhold {
			return fmt.Errorf("tool response for %s could not be inspected; not forwarded", ex.tool)
		}
	case match.Error != nil:
		// A JSON-RPC error's message reaches the agent too: scan it like a result.
		v := g.InspectResult(ctx, ex.session, ex.tool, match.Error.Message)
		p.recordVerdict(span, v)
		if v.Withhold {
			body = rewriteResult(ct, body, ex.reqID, withheldResult(nil, ex.tool, withheldScore(v)))
		}
	default:
		var res CallToolResult
		var v guard.ResultVerdict
		if err := json.Unmarshal(match.Result, &res); err != nil {
			v = g.Unscannable(ex.session, ex.tool, "tool result not understood: "+err.Error())
		} else {
			v = g.InspectResult(ctx, ex.session, ex.tool, res.Text())
		}
		p.recordVerdict(span, v)
		if v.Withhold {
			body = rewriteResult(ct, body, ex.reqID, withheldResult(match.Result, ex.tool, withheldScore(v)))
		}
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// withheldScore is the score shown in a withheld message; -1 means "not scanned".
func withheldScore(v guard.ResultVerdict) float64 {
	if v.Failure {
		return -1
	}
	return v.Score
}

func (p *Proxy) recordVerdict(span trace.Span, v guard.ResultVerdict) {
	if v.Error != "" {
		p.gc.classifierErrors.Add(1)
		span.SetAttributes(attribute.String("toolwall.classifier_error", v.Error))
		if v.Withhold {
			p.gc.withheld.Add(1)
			span.SetAttributes(attribute.Bool("toolwall.result_withheld", true))
		}
		return
	}
	if !v.Scanned {
		return
	}
	p.gc.scanned.Add(1)
	span.SetAttributes(attribute.Float64("toolwall.injection_score", v.Score),
		attribute.Bool("toolwall.injection_detected", v.Malicious))
	if v.Malicious {
		p.gc.flagged.Add(1)
	}
	if v.Withhold {
		p.gc.withheld.Add(1)
		span.SetAttributes(attribute.Bool("toolwall.result_withheld", true))
	}
}

// rewriteResult replaces the result of the response with the given id,
// in either a JSON body or an SSE stream. Everything else is kept as is.
func rewriteResult(contentType string, body []byte, id string, result json.RawMessage) []byte {
	replace := func(data []byte) ([]byte, bool) {
		msgs, err := ParseMessages(data)
		if err != nil {
			return nil, false
		}
		changed := false
		for i := range msgs {
			if msgs[i].Method == "" && msgs[i].IDString() == id {
				msgs[i].Result, msgs[i].Error, changed = result, nil, true
			}
		}
		if !changed {
			return nil, false
		}
		var out []byte
		if len(msgs) == 1 && bytes.TrimSpace(data)[0] != '[' {
			out, _ = json.Marshal(msgs[0])
		} else {
			out, _ = json.Marshal(msgs)
		}
		return out, true
	}

	if !strings.HasPrefix(contentType, "text/event-stream") {
		if out, ok := replace(body); ok {
			return out
		}
		return body
	}

	var out bytes.Buffer
	var event []string
	flush := func() {
		var data []string
		for _, l := range event {
			if strings.HasPrefix(l, "data:") {
				data = append(data, strings.TrimPrefix(strings.TrimPrefix(l, "data:"), " "))
			}
		}
		if newData, ok := replace([]byte(strings.Join(data, "\n"))); ok {
			wrote := false
			for _, l := range event {
				if strings.HasPrefix(l, "data:") {
					if !wrote {
						out.WriteString("data: " + string(newData) + "\n")
						wrote = true
					}
					continue
				}
				out.WriteString(l + "\n")
			}
		} else {
			for _, l := range event {
				out.WriteString(l + "\n")
			}
		}
		event = event[:0]
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64*1024), len(body)+1)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			out.WriteString("\n")
			continue
		}
		event = append(event, line)
	}
	if len(event) > 0 {
		flush()
	}
	return out.Bytes()
}

// withheldResult keeps the original result's envelope (resultType, _meta) but
// replaces its content, and drops structuredContent: servers put the same
// text there, and a client that reads it would otherwise still see the
// injection. It is marked isError: tools that declare an output schema must
// return structuredContent on success, and MCP clients reject a successful
// result without it, but skip that validation for error results. "The output
// could not be delivered safely" is an error from the agent's point of view.
func withheldResult(orig json.RawMessage, tool string, score float64) json.RawMessage {
	r := map[string]json.RawMessage{}
	_ = json.Unmarshal(orig, &r)
	delete(r, "structuredContent")
	content, _ := json.Marshal([]map[string]string{{"type": "text", "text": guard.WithheldText(tool, score)}})
	r["content"] = content
	r["isError"] = json.RawMessage("true")
	if _, ok := r["resultType"]; !ok {
		r["resultType"] = json.RawMessage(`"complete"`)
	}
	out, _ := json.Marshal(r)
	return out
}
