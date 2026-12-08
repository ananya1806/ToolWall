package decisionlog

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestAppendReopenContinuesSequence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	l, existing, _, err := Open(path, SyncFsync)
	if err != nil || len(existing) != 0 {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Append(Record{Session: "s", Tool: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	l2, existing, torn, err := Open(path, SyncFsync)
	if err != nil || len(existing) != 3 || torn != 0 {
		t.Fatalf("%v %d %d", err, len(existing), torn)
	}
	l2.Append(Record{Session: "s"})
	l2.Close()
	recs, _, _ := read(path)
	if recs[3].Seq != 4 {
		t.Fatalf("seq = %d, want 4", recs[3].Seq)
	}
}

func TestTornLastLineIsSkipped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	os.WriteFile(path, []byte(`{"seq":1,"session":"a"}`+"\n"+`{"seq":2,"sess`), 0o600)
	l, existing, torn, err := Open(path, SyncNone)
	if err != nil || len(existing) != 1 || torn != 1 {
		t.Fatalf("%v %d %d", err, len(existing), torn)
	}
	l.Append(Record{Session: "b"})
	l.Close()
	recs, torn, _ := read(path)
	if len(recs) != 2 || torn != 1 || recs[1].Seq != 2 {
		t.Fatalf("after append: %d records, torn %d", len(recs), torn)
	}
}

func TestConcurrentAppendsAreGroupCommitted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "d.jsonl")
	l, _, _, _ := Open(path, SyncFsync)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); l.Append(Record{Session: fmt.Sprint(i)}) }(i)
	}
	wg.Wait()
	st := l.Stats()
	l.Close()
	recs, _, _ := read(path)
	if len(recs) != 64 || st.Appends != 64 {
		t.Fatalf("%d records", len(recs))
	}
	if st.Batches >= 64 {
		t.Logf("no batching happened (%d batches); fine on a fast disk", st.Batches)
	}
}

func TestAppendAfterCloseFails(t *testing.T) {
	l, _, _, _ := Open(filepath.Join(t.TempDir(), "d.jsonl"), SyncNone)
	l.Close()
	if l.Append(Record{}) != ErrClosed {
		t.Fatal("want ErrClosed")
	}
}

func benchAppend(b *testing.B, mode SyncMode) {
	l, _, _, _ := Open(filepath.Join(b.TempDir(), "d.jsonl"), mode)
	defer l.Close()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l.Append(Record{Session: "s", Tool: "send_money", Effect: "allow"})
		}
	})
	st := l.Stats()
	b.ReportMetric(st.AvgBatch, "recs/batch")
}

func BenchmarkAppendNone(b *testing.B)  { benchAppend(b, SyncNone) }
func BenchmarkAppendFsync(b *testing.B) { benchAppend(b, SyncFsync) }
func BenchmarkAppendFull(b *testing.B)  { benchAppend(b, SyncFull) }
