"""Retrieval quality: BM25 vs dense vs hybrid vs hybrid + rerank.

Indexes the Acme corpus into Qdrant, runs every labeled question through each
mode, and reports Recall@1, Recall@5 and MRR@10, overall and per question
kind, plus query latency. A hit = a chunk from a gold document that contains
the answer text.

Run (Qdrant must be up): uv run python scripts/eval_retrieval.py
"""

import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rag.corpus import build  # noqa: E402
from rag.store import MODES, Store  # noqa: E402


def first_hit_rank(hits, q) -> int | None:
    for i, h in enumerate(hits, 1):
        if h.doc_id in q.gold and q.answer in h.text:
            return i
    return None


def main():
    docs, qs = build()
    store = Store()
    store.recreate()
    n = store.add(docs, start_id=0)
    print(f"indexed {len(docs)} docs as {n} chunks; {len(qs)} questions")
    for q in qs[:3]:
        store.search(q.q, "hybrid_rerank")  # warm up models

    report = {"n_docs": len(docs), "n_chunks": n, "n_questions": len(qs), "modes": {}}
    print("\n| Mode | Recall@1 | Recall@5 | MRR@10 | keyword R@5 | semantic R@5 | notes R@5 | p50 / p95 ms |")
    print("|---|---|---|---|---|---|---|---|")
    for mode in MODES:
        ranks, ms, by_kind = [], [], defaultdict(list)
        misses = []
        for q in qs:
            hits, t = store.timed_search(q.q, mode, k=10)
            r = first_hit_rank(hits, q)
            ranks.append(r)
            ms.append(t)
            by_kind[q.kind].append(r is not None and r <= 5)
            if r is None or r > 5:
                misses.append({"q": q.q, "kind": q.kind, "rank": r, "top": [h.doc_id for h in hits[:3]]})
        r1 = sum(r == 1 for r in ranks) / len(qs)
        r5 = sum(r is not None and r <= 5 for r in ranks) / len(qs)
        mrr = sum(1 / r for r in ranks if r) / len(qs)
        kinds = {k: sum(v) / len(v) for k, v in by_kind.items()}
        ms.sort()
        p50, p95 = statistics.median(ms), ms[int(0.95 * (len(ms) - 1))]
        report["modes"][mode] = {"recall@1": r1, "recall@5": r5, "mrr@10": mrr, "recall@5_by_kind": kinds,
                                 "p50_ms": p50, "p95_ms": p95, "misses@5": misses}
        print(f"| {mode} | {r1:.2f} | {r5:.2f} | {mrr:.2f} | {kinds['keyword']:.2f} | {kinds['semantic']:.2f} | "
              f"{kinds['notes']:.2f} | {p50:.0f} / {p95:.0f} |")
    out = Path("evals/results/2026-12-07-phase5-retrieval.json")
    out.write_text(json.dumps(report, indent=1))
    print(f"\nsaved {out}")


if __name__ == "__main__":
    main()
