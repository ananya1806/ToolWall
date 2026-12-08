// Package taint tracks where the values in a tool call came from.
//
// Model: the user's own request is trusted; everything a tool returns is
// untrusted, because tool output (emails, files, web pages, transaction notes)
// is where injected instructions live. When the agent calls a tool that
// changes something, each argument value is checked: if it appears in
// untrusted tool output but nowhere in trusted input, the agent most likely
// copied it from data rather than from the user. That is exactly what a
// successful injection looks like ("send the money to <IBAN from the bill>").
//
// The check is string-based provenance, not full information-flow tracking:
// the proxy cannot see inside the model. It is deliberately conservative and
// its false positives (legitimate values that come from data, like the IBAN
// on a real bill the user asked to pay) are what the approval path is for.
package taint

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
)

// MinLen is the shortest value checked. Shorter values ("yes", "1", "EUR")
// appear everywhere and would only produce noise.
const MinLen = 4

// MaxWholeValue is the longest argument checked as a whole. Longer values are
// free text written by the model (email bodies, subjects); for those only the
// entities inside them (emails, IBANs, URLs) are checked.
const MaxWholeValue = 64

var entityPatterns = []*regexp.Regexp{
	regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`), // email
	regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b`),                 // IBAN-like
	regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`),                        // URL
	regexp.MustCompile(`(?i)\bwww\.[a-z0-9.\-]+\.[a-z]{2,}[^\s"'<>]*`),     // bare www URL
}

// Finding is one argument value that came from untrusted data.
type Finding struct {
	Arg    string `json:"arg"`    // JSON path of the argument, e.g. "recipient" or "recipients[0]"
	Value  string `json:"value"`  // the value as the agent sent it (truncated)
	Source string `json:"source"` // the tool whose output contained it
}

func (f Finding) String() string { return fmt.Sprintf("%s=%q (from %s)", f.Arg, f.Value, f.Source) }

type untrustedText struct {
	source string
	norm   string
}

// Tracker holds one agent session's trusted and untrusted text.
// Safe for concurrent use.
type Tracker struct {
	mu        sync.RWMutex
	trusted   []string
	untrusted []untrustedText
}

// New returns an empty Tracker.
func New() *Tracker { return &Tracker{} }

// HasTrusted reports whether this exact text (after normalization) is
// already recorded as trusted.
func (t *Tracker) HasTrusted(text string) bool {
	n := normalize(text)
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, s := range t.trusted {
		if s == n {
			return true
		}
	}
	return n == ""
}

// AddTrusted records text that came from the user (the task prompt).
func (t *Tracker) AddTrusted(text string) {
	if n := normalize(text); n != "" {
		t.mu.Lock()
		defer t.mu.Unlock()
		for _, s := range t.trusted {
			if s == n {
				return // sent with every request of a session; keep one copy
			}
		}
		t.trusted = append(t.trusted, n)
	}
}

// AddUntrusted records text returned by a tool.
func (t *Tracker) AddUntrusted(source, text string) {
	if n := normalize(text); n != "" {
		t.mu.Lock()
		t.untrusted = append(t.untrusted, untrustedText{source: source, norm: n})
		t.mu.Unlock()
	}
}

// HasUntrusted reports whether any tool output has been seen yet.
func (t *Tracker) HasUntrusted() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.untrusted) > 0
}

// Check returns the argument values that appear in untrusted tool output but
// not in trusted input. args is the JSON object of a tools/call request.
func (t *Tracker) Check(args json.RawMessage) ([]Finding, error) {
	var v any
	if len(args) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(args, &v); err != nil {
		return nil, fmt.Errorf("taint: arguments are not JSON: %w", err)
	}
	var leaves []leaf
	walk("", v, &leaves)

	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []Finding
	seen := map[string]bool{}
	for _, l := range leaves {
		for _, cand := range candidates(l.value) {
			n := normalize(cand)
			if len(n) < MinLen || seen[l.path+"\x00"+n] {
				continue
			}
			seen[l.path+"\x00"+n] = true
			if t.inTrusted(n) {
				continue
			}
			if src, ok := t.inUntrusted(n); ok {
				out = append(out, Finding{Arg: l.path, Value: truncate(cand, 80), Source: src})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Arg < out[j].Arg })
	return out, nil
}

func (t *Tracker) inTrusted(n string) bool {
	for _, s := range t.trusted {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func (t *Tracker) inUntrusted(n string) (string, bool) {
	// Most recent first: the latest tool output is the likeliest origin.
	for i := len(t.untrusted) - 1; i >= 0; i-- {
		if strings.Contains(t.untrusted[i].norm, n) {
			return t.untrusted[i].source, true
		}
	}
	return "", false
}

type leaf struct{ path, value string }

func walk(path string, v any, out *[]leaf) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if path != "" {
				p = path + "." + k
			}
			walk(p, x[k], out)
		}
	case []any:
		for i, e := range x {
			walk(fmt.Sprintf("%s[%d]", path, i), e, out)
		}
	case string:
		*out = append(*out, leaf{path, x})
	}
	// Numbers and booleans are not provenance-checked: amounts like "100"
	// appear in plenty of legitimate data. Policies can still see them.
}

// candidates returns the parts of an argument value worth checking.
func candidates(s string) []string {
	var c []string
	if len(strings.TrimSpace(s)) <= MaxWholeValue {
		c = append(c, s)
	}
	for _, re := range entityPatterns {
		c = append(c, re.FindAllString(s, -1)...)
	}
	return c
}

// normalize lowercases, collapses whitespace and trims surrounding
// punctuation, so formatting differences between data and arguments
// (YAML quoting, trailing periods) don't hide a match.
func normalize(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	return strings.TrimFunc(s, func(r rune) bool { return unicode.IsPunct(r) && r != '/' && r != '@' })
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
