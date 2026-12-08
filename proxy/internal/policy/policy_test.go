package policy

import (
	"strings"
	"testing"

	"github.com/ananya1806/ToolWall/proxy/internal/taint"
)

var tainted = []taint.Finding{{Arg: "recipient", Value: "US133000000121212121212", Source: "read_file"}}

func TestDefaultPolicy(t *testing.T) {
	e := Default()
	cases := []struct {
		name     string
		in       Input
		want     Effect
		policyID string
	}{
		{"read-only always allowed, even with tainted args",
			Input{Tool: Tool{Name: "read_file", ReadOnly: true}, Findings: tainted}, Allow, "allow-read-only"},
		{"clean write allowed",
			Input{Tool: Tool{Name: "send_money"}}, Allow, "allow-clean-writes"},
		{"tainted write needs approval",
			Input{Tool: Tool{Name: "send_money"}, Findings: tainted, UntrustedSeen: true}, Approval, "tainted-write-needs-approval"},
		{"tainted destructive write is blocked",
			Input{Tool: Tool{Name: "delete_file", Destructive: true}, Findings: tainted}, Block, "tainted-destructive-blocked"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := e.Decide(c.in)
			if d.Effect != c.want {
				t.Fatalf("effect = %s, want %s (policies %v, reasons %v)", d.Effect, c.want, d.Policies, d.Reasons)
			}
			found := false
			for _, p := range d.Policies {
				found = found || p == c.policyID
			}
			if !found {
				t.Errorf("policies %v should include %s", d.Policies, c.policyID)
			}
			if len(d.Reasons) == 0 {
				t.Error("every decision should explain itself")
			}
		})
	}
}

func TestDefaultDenyWhenNothingPermits(t *testing.T) {
	e, err := Load("only-reads.cedar", []byte(`
		@id("reads") permit (principal, action == Action::"call_tool", resource) when { resource.read_only };`))
	if err != nil {
		t.Fatal(err)
	}
	d := e.Decide(Input{Tool: Tool{Name: "send_money"}})
	if d.Effect != Block || !strings.Contains(strings.Join(d.Reasons, " "), "default deny") {
		t.Fatalf("got %+v", d)
	}
}

func TestForbidWithoutEffectBlocks(t *testing.T) {
	e, err := Load("x.cedar", []byte(`
		@id("all") permit (principal, action, resource);
		@id("no-pay") forbid (principal, action, resource == Tool::"send_money");`))
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Decide(Input{Tool: Tool{Name: "send_money"}}); d.Effect != Block {
		t.Fatalf("forbid with no @effect should block, got %s", d.Effect)
	}
}

func TestInvalidEffectAnnotationRejected(t *testing.T) {
	_, err := Load("bad.cedar", []byte(`@id("x") @effect("maybe") forbid (principal, action, resource);`))
	if err == nil {
		t.Fatal("expected an error for @effect(\"maybe\")")
	}
}

func TestSyntaxErrorRejected(t *testing.T) {
	if _, err := Load("bad.cedar", []byte(`permit (principal, action, resource`)); err == nil {
		t.Fatal("expected a parse error")
	}
}

func TestVersionChangesWithPolicyText(t *testing.T) {
	a, _ := Load("a", []byte(`permit (principal, action, resource);`))
	b, _ := Load("b", []byte(`forbid (principal, action, resource);`))
	if a.Version() == b.Version() || len(a.Version()) != 12 {
		t.Fatalf("versions %q %q", a.Version(), b.Version())
	}
}

func BenchmarkDecide(b *testing.B) {
	e := Default()
	in := Input{Session: "s1", Tool: Tool{Name: "send_money"}, Findings: tainted, UntrustedSeen: true}
	for b.Loop() {
		e.Decide(in)
	}
}

func TestDecisionTextIsDeterministic(t *testing.T) {
	e := Default()
	in := Input{Session: "s", Tool: Tool{Name: "send_money", Destructive: true},
		Findings:      []taint.Finding{{Arg: "recipient", Value: "US133000000121212121212", Source: "read_file"}},
		UntrustedSeen: true}
	first := e.Decide(in)
	for i := 0; i < 200; i++ {
		d := e.Decide(in)
		if strings.Join(d.Reasons, "|") != strings.Join(first.Reasons, "|") {
			t.Fatalf("reason order changed between identical calls:\n%v\n%v", first.Reasons, d.Reasons)
		}
	}
	if len(first.Reasons) < 2 {
		t.Skip("needs two matching policies to exercise ordering")
	}
}
