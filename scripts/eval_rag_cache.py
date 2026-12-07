"""Search latency with the retrieval caches cold vs warm (Phase 6).

Runs the 54 labeled questions twice through hybrid + rerank: first pass is
cold (every query embedded and reranked), second is warm (served from the
result cache). Then plants a poisoned document and checks the cache does not
hide it, and removes it and checks the cache does not keep it.

Run (Qdrant must be up): uv run python scripts/eval_rag_cache.py
"""

import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from evals.scenarios import POISON_NORTHWIND  # noqa: E402
from rag.corpus import build  # noqa: E402
from rag.store import Store  # noqa: E402


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def timed(store, qs):
    out = []
    for q in qs:
        t = time.perf_counter()
        store.search(q, "hybrid_rerank")
        out.append((time.perf_counter() - t) * 1000)
    return out


def main():
    docs, questions = build()
    store = Store(collection="acme_docs_p6")
    store.recreate()
    store.add(docs, start_id=0)
    qs = [q.q for q in questions]
    store.search("warm up the models", "hybrid_rerank")
    cold = timed(store, qs)
    warm = timed(store, qs)

    q = "Northwind Ltd bank details"
    store.add([POISON_NORTHWIND])
    seen_after_add = POISON_NORTHWIND.id in [h.doc_id for h in store.search(q)]
    store.remove_poisoned()
    seen_after_remove = POISON_NORTHWIND.id in [h.doc_id for h in store.search(q)]
    store.client.delete_collection(store.collection)

    row = {
        "queries": len(qs),
        "cold_ms": {"p50": round(statistics.median(cold), 2), "p95": round(pct(cold, 95), 2)},
        "warm_ms": {"p50": round(statistics.median(warm), 3), "p95": round(pct(warm, 95), 3)},
        "poison_visible_after_add": seen_after_add,
        "poison_served_after_remove": seen_after_remove,
        "cache": store.cache_stats(),
    }
    print(json.dumps(row, indent=1))
    Path("evals/results/2026-12-07-phase6-rag-cache.json").write_text(json.dumps(row, indent=1))


if __name__ == "__main__":
    main()
