// Package decisionlog is ToolWall's write-ahead log of guard decisions.
//
// Every tools/call decision is appended before the call is forwarded (or the
// block message is sent). If the append fails, the call is refused: a
// decision ToolWall cannot record is a decision it does not make.
//
// Durability is a setting, because the cost differs by orders of magnitude:
//
//   - SyncNone: write(2) only. Survives a crash of the proxy process (kill -9):
//     the data is in the OS page cache. Lost on power failure or kernel panic.
//   - SyncFsync: fsync(2) after each batch. On macOS this flushes to the drive,
//     not through the drive's own cache.
//   - SyncFull: F_FULLFSYNC on macOS (fsync elsewhere): through the drive
//     cache. Survives power loss.
//
// Appends are group-committed: one writer goroutine takes every record queued
// so far, writes them with one call and syncs once, so concurrent calls share
// the sync cost.
//
// Records hold an argument hash, not argument values: arguments can carry
// secrets (an SSO code, an IBAN), and the log outlives the session.
package decisionlog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// SyncMode selects durability.
type SyncMode string

const (
	SyncNone  SyncMode = "none"
	SyncFsync SyncMode = "fsync"
	SyncFull  SyncMode = "full"
)

// Record is one guard decision.
type Record struct {
	Seq      int64     `json:"seq"`
	Time     time.Time `json:"t"`
	Session  string    `json:"session"`
	ReqID    string    `json:"req_id"`
	Tool     string    `json:"tool"`
	ArgsHash string    `json:"args_sha256"`
	Effect   string    `json:"effect"`
	Allowed  bool      `json:"allowed"`
	Layer    string    `json:"layer"`
	Policies []string  `json:"policies,omitempty"`
	Tainted  []string  `json:"tainted_args,omitempty"` // "arg<-source"
}

// HashArgs returns the hex sha256 of raw arguments.
func HashArgs(args []byte) string {
	h := sha256.Sum256(args)
	return hex.EncodeToString(h[:])
}

// ErrClosed is returned by Append after Close.
var ErrClosed = errors.New("decision log closed")

type pending struct {
	line []byte
	done chan error
}

// Log is an append-only JSONL file. Safe for concurrent use.
type Log struct {
	f    *os.File
	mode SyncMode
	seq  atomic.Int64

	mu     sync.Mutex
	queue  []pending
	wake   chan struct{}
	closed bool
	stop   chan struct{}
	done   chan struct{}

	appends, batches, failures atomic.Int64
	syncNanos                  atomic.Int64
}

// Stats is reported in /stats.
type Stats struct {
	Path      string  `json:"path"`
	Sync      string  `json:"sync"`
	Appends   int64   `json:"appends"`
	Batches   int64   `json:"batches"`
	Failures  int64   `json:"failures"`
	AvgBatch  float64 `json:"avg_batch"`
	AvgSyncMs float64 `json:"avg_sync_ms"`
}

// Open opens (or creates) the log for appending. It returns the records
// already in it, so the caller can restore state; a torn last line (a crash
// mid-write) is skipped and counted in torn.
func Open(path string, mode SyncMode) (l *Log, existing []Record, torn int, err error) {
	switch mode {
	case SyncNone, SyncFsync, SyncFull:
	default:
		return nil, nil, 0, fmt.Errorf("decisionlog: sync must be none, fsync or full")
	}
	existing, torn, err = read(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, 0, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, 0, err
	}
	l = &Log{f: f, mode: mode, wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	if n := len(existing); n > 0 {
		l.seq.Store(existing[n-1].Seq)
	}
	if torn > 0 {
		// Start on a fresh line so the next record is not glued to the torn one.
		if _, err := f.Write([]byte("\n")); err != nil {
			f.Close()
			return nil, nil, 0, err
		}
	}
	go l.writer()
	return l, existing, torn, nil
}

func read(path string) ([]Record, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	var out []Record
	torn := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r Record
		if json.Unmarshal(line, &r) != nil {
			torn++
			continue
		}
		out = append(out, r)
	}
	return out, torn, sc.Err()
}

// Append assigns a sequence number and returns once the record is written
// (and synced, per the mode).
func (l *Log) Append(r Record) error {
	r.Seq = l.seq.Add(1)
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	p := pending{line: append(line, '\n'), done: make(chan error, 1)}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return ErrClosed
	}
	l.queue = append(l.queue, p)
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
	err = <-p.done
	if err != nil {
		l.failures.Add(1)
	}
	return err
}

func (l *Log) writer() {
	defer close(l.done)
	for {
		select {
		case <-l.wake:
		case <-l.stop:
			l.flush()
			return
		}
		l.flush()
	}
}

func (l *Log) flush() {
	l.mu.Lock()
	batch := l.queue
	l.queue = nil
	l.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	var buf bytes.Buffer
	for _, p := range batch {
		buf.Write(p.line)
	}
	_, err := l.f.Write(buf.Bytes())
	if err == nil && l.mode != SyncNone {
		t := time.Now()
		err = l.sync()
		l.syncNanos.Add(int64(time.Since(t)))
	}
	l.batches.Add(1)
	l.appends.Add(int64(len(batch)))
	for _, p := range batch {
		p.done <- err
	}
}

// Close flushes queued records and closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()
	close(l.stop)
	<-l.done
	return l.f.Close()
}

// Stats snapshots counters.
func (l *Log) Stats() Stats {
	s := Stats{Path: l.f.Name(), Sync: string(l.mode), Appends: l.appends.Load(),
		Batches: l.batches.Load(), Failures: l.failures.Load()}
	if s.Batches > 0 {
		s.AvgBatch = float64(s.Appends) / float64(s.Batches)
		if l.mode != SyncNone {
			s.AvgSyncMs = float64(l.syncNanos.Load()) / float64(s.Batches) / 1e6
		}
	}
	return s
}
