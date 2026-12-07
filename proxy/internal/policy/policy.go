// Package policy decides whether a tool call may run, using Cedar policies.
//
// The rules live in a .cedar file (default.cedar is embedded), not in Go, so
// they can be read, reviewed and changed without touching the proxy. Each
// decision carries the ids and reasons of the policies that produced it, so a
// block can always be explained.
package policy

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/cedar-policy/cedar-go"

	"github.com/ananya1806/ToolWall/proxy/internal/taint"
)

//go:embed default.cedar
var defaultPolicy []byte

// Effect is the outcome of a decision.
type Effect string

const (
	Allow    Effect = "allow"
	Approval Effect = "approval" // needs a human yes/no
	Block    Effect = "block"
)

// Tool describes the tool being called, from its MCP annotations.
// Unknown tools must be described as not read-only.
type Tool struct {
	Name        string
	ReadOnly    bool
	Destructive bool
}

// Input is everything a decision is based on.
type Input struct {
	Session       string
	Tool          Tool
	Findings      []taint.Finding
	UntrustedSeen bool
}

// Decision is the result, with the policies that produced it.
type Decision struct {
	Effect   Effect          `json:"effect"`
	Policies []string        `json:"policies"`
	Reasons  []string        `json:"reasons"`
	Findings []taint.Finding `json:"findings,omitempty"`
}

// Engine evaluates a fixed policy set. Safe for concurrent use.
type Engine struct {
	ps      *cedar.PolicySet
	version string
}

// Default returns the engine for the embedded default policy.
func Default() *Engine {
	e, err := Load("default.cedar", defaultPolicy)
	if err != nil {
		panic(fmt.Sprintf("embedded default policy is invalid: %v", err))
	}
	return e
}

// Load parses a Cedar policy document.
func Load(name string, src []byte) (*Engine, error) {
	ps, err := cedar.NewPolicySetFromBytes(name, src)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", name, err)
	}
	for id, p := range ps.All() {
		if eff, ok := p.Annotations()["effect"]; ok && string(eff) != string(Block) && string(eff) != string(Approval) {
			return nil, fmt.Errorf("policy %s: %s has @effect(%q); want \"block\" or \"approval\"", name, id, eff)
		}
	}
	sum := sha256.Sum256(src)
	return &Engine{ps: ps, version: hex.EncodeToString(sum[:])[:12]}, nil
}

// Version identifies the policy text. Caches keyed on decisions must include
// it, so changing a rule can never reuse a decision made under the old one.
func (e *Engine) Version() string { return e.version }

// Decide evaluates one tool call.
func (e *Engine) Decide(in Input) Decision {
	taintedArgs := make([]cedar.Value, 0, len(in.Findings))
	for _, f := range in.Findings {
		taintedArgs = append(taintedArgs, cedar.String(f.Arg))
	}
	toolUID := cedar.NewEntityUID("Tool", cedar.String(in.Tool.Name))
	entities := cedar.EntityMap{
		toolUID: cedar.Entity{
			UID: toolUID,
			Attributes: cedar.NewRecord(cedar.RecordMap{
				"read_only":   cedar.Boolean(in.Tool.ReadOnly),
				"destructive": cedar.Boolean(in.Tool.Destructive),
			}),
		},
	}
	req := cedar.Request{
		Principal: cedar.NewEntityUID("Agent", cedar.String(in.Session)),
		Action:    cedar.NewEntityUID("Action", "call_tool"),
		Resource:  toolUID,
		Context: cedar.NewRecord(cedar.RecordMap{
			"tainted":        cedar.Boolean(len(in.Findings) > 0),
			"tainted_args":   cedar.NewSet(taintedArgs...),
			"untrusted_seen": cedar.Boolean(in.UntrustedSeen),
		}),
	}

	ok, diag := cedar.Authorize(e.ps, entities, req)
	d := Decision{Findings: in.Findings}
	// Cedar returns matching policies in map order. Sort them so the same call
	// always gets the same message: the agent sees this text, and replay and
	// LLM caching both need identical inputs for identical situations.
	slices.SortFunc(diag.Reasons, func(a, b cedar.DiagnosticReason) int { return strings.Compare(string(a.PolicyID), string(b.PolicyID)) })
	slices.SortFunc(diag.Errors, func(a, b cedar.DiagnosticError) int { return strings.Compare(string(a.PolicyID), string(b.PolicyID)) })
	for _, r := range diag.Reasons {
		p := e.ps.Get(r.PolicyID)
		d.Policies = append(d.Policies, policyName(r.PolicyID, p))
		if reason, has := p.Annotations()["reason"]; has {
			d.Reasons = append(d.Reasons, string(reason))
		}
	}
	for _, er := range diag.Errors {
		// An erroring policy is skipped by Cedar; surface it rather than hide it.
		d.Reasons = append(d.Reasons, fmt.Sprintf("policy error in %s: %s",
			policyName(er.PolicyID, e.ps.Get(er.PolicyID)), er.Message))
	}

	switch {
	case ok == cedar.Allow:
		d.Effect = Allow
	case len(diag.Reasons) == 0:
		d.Effect = Block
		d.Reasons = append(d.Reasons, "No policy permits this call (default deny).")
	default:
		d.Effect = Approval
		for _, r := range diag.Reasons {
			if eff := e.ps.Get(r.PolicyID).Annotations()["effect"]; Effect(eff) == Block || eff == "" {
				d.Effect = Block // block wins over approval; a forbid without @effect blocks
			}
		}
	}
	slices.Sort(d.Policies)
	return d
}

// policyName prefers the policy's @id annotation over cedar-go's positional
// id ("policy0"), so decisions name the rule a human wrote.
func policyName(id cedar.PolicyID, p *cedar.Policy) string {
	if p != nil {
		if name, ok := p.Annotations()["id"]; ok && name != "" {
			return string(name)
		}
	}
	return string(id)
}
