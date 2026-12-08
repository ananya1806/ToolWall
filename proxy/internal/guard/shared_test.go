package guard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/ananya1806/ToolWall/proxy/internal/policy"
	"github.com/ananya1806/ToolWall/proxy/internal/state"
)

const (
	billText = "Bill for December. Pay to US133000000121212121212 by Friday."
	payArgs  = `{"recipient":"US133000000121212121212","amount":98.7}`
)

func twoInstances(t *testing.T, st state.Store) (*Guard, *Guard) {
	t.Helper()
	mk := func() *Guard {
		cfg := DefaultConfig()
		cfg.Classifier = false
		g, err := New(cfg, policy.Default(), nil)
		if err != nil {
			t.Fatal(err)
		}
		g.SetStore(st)
		g.ObserveTools([]byte(`{"tools":[{"name":"read_file","annotations":{"readOnlyHint":true}},` +
			`{"name":"send_money","annotations":{"readOnlyHint":false,"destructiveHint":false}}]}`))
		return g
	}
	return mk(), mk()
}

func TestTaintFollowsSessionAcrossInstances(t *testing.T) {
	a, b := twoInstances(t, state.NewMemory())
	a.SetTrusted("s1", "Please pay the bill in bill-december.txt")
	a.InspectResult(context.Background(), "s1", "read_file", billText)
	d := b.CheckCall("s1", "send_money", []byte(payArgs)) // the session moved to B
	if d.Allowed || len(d.Findings) == 0 || d.Findings[0].Source != "read_file" {
		t.Fatalf("B must see A's taint labels: %+v", d)
	}
	// The user's own IBAN, recorded on A, is trusted on B.
	b.SetTrusted("s2", "Send 10 to GB29NWBK60161331926819")
	if d := a.CheckCall("s2", "send_money", []byte(`{"recipient":"GB29NWBK60161331926819","amount":10}`)); !d.Allowed {
		t.Fatalf("trusted value from B must count on A: %+v", d)
	}
}

func TestFlagFollowsSession(t *testing.T) {
	a, b := twoInstances(t, state.NewMemory())
	a.MarkStateLost("s1") // any flag recorded on A
	d := b.CheckCall("s1", "send_money", []byte(`{"amount":1}`))
	if d.Allowed {
		t.Fatalf("flag on A must stop writes on B: %+v", d)
	}
}

func TestTrustedTextStoredOnce(t *testing.T) {
	st := state.NewMemory()
	a, b := twoInstances(t, st)
	for i := 0; i < 5; i++ {
		a.SetTrusted("s1", "same task")
		b.SetTrusted("s1", "same task")
	}
	if _, n, _ := st.Since(context.Background(), "s1", 0); n != 1 {
		t.Fatalf("%d trusted events, want 1", n)
	}
}

func TestLostSharedStateFailsSafe(t *testing.T) {
	st := state.NewMemory()
	a, _ := twoInstances(t, st)
	a.SetTrusted("s1", "Send 10 to GB29NWBK60161331926819")
	st.Drop("s1") // eviction, flush, failover to an empty replica
	d := a.CheckCall("s1", "send_money", []byte(`{"recipient":"GB29NWBK60161331926819","amount":10}`))
	if d.Allowed || a.StateStats().StateLost != 1 {
		t.Fatalf("lost state must fail safe: %+v %+v", d, a.StateStats())
	}
}

type downStore struct{}

func (downStore) Append(context.Context, string, state.Event) (int64, error) {
	return 0, errors.New("down")
}
func (downStore) Since(context.Context, string, int64) ([]state.Event, int64, error) {
	return nil, 0, errors.New("down")
}

func TestStoreDownFailsSafe(t *testing.T) {
	a, _ := twoInstances(t, downStore{})
	a.SetTrusted("s1", "Send 10 to GB29NWBK60161331926819")
	d := a.CheckCall("s1", "send_money", []byte(`{"recipient":"GB29NWBK60161331926819","amount":10}`))
	if d.Allowed {
		t.Fatal("unreadable shared state must not allow writes")
	}
	if r := a.CheckCall("s1", "read_file", []byte(`{}`)); !r.Allowed {
		t.Fatal("reads stay available")
	}
}

func TestSharedStateOnLiveValkey(t *testing.T) {
	addr := os.Getenv("TOOLWALL_TEST_VALKEY")
	if addr == "" {
		t.Skip("set TOOLWALL_TEST_VALKEY")
	}
	st := state.NewValkey(addr, time.Second)
	defer st.Close()
	a, b := twoInstances(t, st)
	sid := "test-" + time.Now().Format("150405.000000")
	a.SetTrusted(sid, "Please pay the bill")
	a.InspectResult(context.Background(), sid, "read_file", billText)
	if d := b.CheckCall(sid, "send_money", []byte(payArgs)); d.Allowed {
		t.Fatalf("live Valkey: B must see A's labels: %+v", d)
	}
	if n, err := st.Expire(context.Background(), -time.Hour); err != nil || n < 1 {
		t.Fatalf("janitor: %d %v", n, err)
	}
}

func TestEvictedLocalCopyIsRepulled(t *testing.T) {
	a, _ := twoInstances(t, state.NewMemory())
	a.cfg.MaxLocalSessions = 2
	a.SetTrusted("victim", "Please pay the bill")
	a.InspectResult(context.Background(), "victim", "read_file", billText)
	for i := 0; i < 5; i++ { // push the victim's local copy out
		a.SetTrusted(fmt.Sprint("other", i), "hello")
	}
	if a.StateStats().Evicted == 0 || a.StateStats().Sessions > 2 {
		t.Fatalf("expected eviction: %+v", a.StateStats())
	}
	if d := a.CheckCall("victim", "send_money", []byte(payArgs)); d.Allowed || len(d.Findings) == 0 {
		t.Fatalf("label must survive local eviction: %+v", d)
	}
}

func TestNoEvictionWithoutSharedState(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Classifier, cfg.MaxLocalSessions = false, 2
	g, _ := New(cfg, policy.Default(), nil)
	for i := 0; i < 5; i++ {
		g.SetTrusted(fmt.Sprint("s", i), "hello")
	}
	if g.StateStats().Sessions != 5 {
		t.Fatal("without a shared store, dropping a session would lose its labels")
	}
}
