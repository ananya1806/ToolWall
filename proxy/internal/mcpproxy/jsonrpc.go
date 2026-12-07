package mcpproxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"mime"
	"strings"
)

// Message is one JSON-RPC 2.0 message: a request, notification or response.
// Fields stay raw so the proxy never re-encodes what it forwards.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError is a JSON-RPC error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// IsRequest reports whether m expects a response (has a method and an id).
func (m Message) IsRequest() bool { return m.Method != "" && len(m.ID) > 0 }

// IDString returns the id as compact text ("7", "\"abc\""), or "" if absent.
func (m Message) IDString() string { return string(bytes.TrimSpace(m.ID)) }

// ToolCallParams are the params of a tools/call request.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// CallToolResult is the subset of a tools/call result the proxy inspects.
type CallToolResult struct {
	IsError bool `json:"isError"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text,omitempty"`
	} `json:"content"`
}

// Text joins the text content blocks of a tool result.
func (r CallToolResult) Text() string {
	var parts []string
	for _, c := range r.Content {
		if c.Type == "text" {
			parts = append(parts, c.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// ParseMessages decodes a JSON-RPC body: a single message or a batch array.
func ParseMessages(body []byte) ([]Message, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, nil
	}
	if body[0] == '[' {
		var batch []Message
		if err := json.Unmarshal(body, &batch); err != nil {
			return nil, err
		}
		return batch, nil
	}
	var m Message
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	return []Message{m}, nil
}

// ParseResponse decodes an MCP HTTP response body, which is either
// application/json or a text/event-stream of JSON-RPC messages. Events that
// fail to parse are skipped: a truncated capture must not break the proxy.
func ParseResponse(contentType string, body []byte) []Message {
	mt, _, _ := mime.ParseMediaType(contentType)
	if mt != "text/event-stream" {
		msgs, _ := ParseMessages(body)
		return msgs
	}

	var out []Message
	var data bytes.Buffer
	flush := func() {
		if data.Len() > 0 {
			if msgs, err := ParseMessages(data.Bytes()); err == nil {
				out = append(out, msgs...)
			}
			data.Reset()
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64*1024), len(body)+1)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush() // blank line ends an event
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return out
}
