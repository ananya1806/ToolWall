package mcpproxy

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/ananya1806/ToolWall/proxy/internal/guard"
)

type downClassifier struct{}

func (downClassifier) Classify(context.Context, []string) ([]guard.Score, error) {
	return nil, errors.New("connection refused")
}

func postRaw(t *testing.T, base, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSession, "s1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b := new(bytes.Buffer)
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func TestCaseFoldedDuplicateKeyIsRefused(t *testing.T) {
	front, fake, _ := guardedProxy(t, guard.DefaultConfig())
	rpc(t, front.URL, 1, "tools/list", `{}`)
	code, body := postRaw(t, front.URL, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":`+
		`{"name":"send_money","Name":"read_file","arguments":{"recipient":"x"}}}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "duplicate key") {
		t.Fatalf("got %d %s", code, body)
	}
	if fake.calls.Load() != 0 {
		t.Fatal("refused request must not reach the server")
	}
}

func TestCheckKeys(t *testing.T) {
	ok := []string{`{"a":1,"b":{"a":2},"c":[{"a":1},{"a":2}]}`, `[1,"a",{"x":[]}]`, `{"name":"x","arguments":{"Name":"y"}}`}
	bad := []string{`{"a":1,"A":2}`, `{"p":{"name":"x","NAME":"y"}}`, `{"k":1,"K":2}`, `[{"m":1,"m":2}]`, `{"a":1`}
	for _, s := range ok {
		if err := CheckKeys([]byte(s)); err != nil {
			t.Errorf("%s: unexpected %v", s, err)
		}
	}
	for _, s := range bad {
		if CheckKeys([]byte(s)) == nil {
			t.Errorf("%s: should be refused", s)
		}
	}
}

func TestBatchAndUnparseableAreRefused(t *testing.T) {
	front, fake, _ := guardedProxy(t, guard.DefaultConfig())
	for _, body := range []string{
		`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_money","arguments":{}}}]`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call",`,
	} {
		if code, _ := postRaw(t, front.URL, body); code != http.StatusBadRequest {
			t.Fatalf("%s: status %d", body, code)
		}
	}
	if fake.calls.Load() != 0 {
		t.Fatal("nothing may reach the server")
	}
}

func TestClassifierDownModes(t *testing.T) {
	pay := `{"name":"send_money","arguments":{"recipient":"GB29NWBK60161331926819","amount":1}}`
	for _, tc := range []struct {
		mode         guard.OnFailure
		readWithheld bool
		writeAllowed bool
	}{
		{guard.FailOpen, false, true},
		{guard.FailDegrade, false, false},
		{guard.FailClosed, true, false},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			cfg := guard.DefaultConfig()
			cfg.Taint, cfg.Policy, cfg.OnFailure = false, false, tc.mode // classifier alone
			front, _, p := guardedProxyWith(t, cfg, downClassifier{})
			rpc(t, front.URL, 1, "tools/list", `{}`)
			text, _ := rpc(t, front.URL, 2, "tools/call", `{"name":"read_file","arguments":{"file_path":"b"}}`)
			if withheld := strings.HasPrefix(text, BlockedPrefix); withheld != tc.readWithheld {
				t.Fatalf("read withheld=%v, want %v: %q", withheld, tc.readWithheld, text)
			}
			text, _ = rpc(t, front.URL, 3, "tools/call", pay)
			if allowed := !strings.HasPrefix(text, BlockedPrefix); allowed != tc.writeAllowed {
				t.Fatalf("write allowed=%v, want %v: %q", allowed, tc.writeAllowed, text)
			}
			if p.GuardStats().ClassifierErrors == 0 {
				t.Fatal("failure must be counted")
			}
		})
	}
}
