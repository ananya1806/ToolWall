"""Hybrid document retrieval over Qdrant: BM25 + dense vectors + cross-encoder rerank.

- BM25 sparse vectors are computed by Qdrant itself (server-side "qdrant/bm25",
  IDF modifier), so keyword search needs no extra model.
- Dense vectors: BAAI/bge-small-en-v1.5 (384-d, cosine), with the query
  instruction bge recommends for short-query -> passage retrieval.
- Rerank: cross-encoder/ms-marco-MiniLM-L6-v2 scores (query, chunk) pairs.

Modes, so they can be compared on the same index:
  bm25 | dense | hybrid (RRF fusion in Qdrant) | hybrid_rerank (hybrid top-N, reranked)

Both models run on CPU: they are small, and the GPU is busy with the LLM and
the injection classifier.

Caching (Phase 6), two caches with different staleness rules:
- Query embeddings, keyed on the query text. An embedding depends only on the
  model and the text, so it never goes stale.
- Search results, keyed on (index version, query, mode, k, candidates). Every
  write to the index (recreate / add / remove) bumps the version, so a result
  computed before a document was added or removed is never served after it.
  This matters for security: a poisoned document that was removed must not
  live on in a cache. The version is per process; with several writers it
  would have to live in shared storage (Phase 8).
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from pathlib import Path

from qdrant_client import QdrantClient, models

from rag.corpus import Doc

ROOT = Path(__file__).resolve().parent.parent
EMBED_MODEL = ROOT / "models" / "bge-small-en-v1.5"
RERANK_MODEL = ROOT / "models" / "ms-marco-MiniLM-L6-v2"
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
COLLECTION = "acme_docs"
MODES = ("bm25", "dense", "hybrid", "hybrid_rerank")
CHUNK_WORDS, CHUNK_OVERLAP = 120, 20


class LRU:
    """A small LRU map with hit/miss counters."""

    def __init__(self, size: int):
        self.size, self.data, self.hits, self.misses = size, OrderedDict(), 0, 0

    def get(self, key):
        if self.size <= 0 or key not in self.data:
            self.misses += 1
            return None
        self.data.move_to_end(key)
        self.hits += 1
        return self.data[key]

    def put(self, key, value) -> None:
        if self.size <= 0:
            return
        self.data[key] = value
        self.data.move_to_end(key)
        while len(self.data) > self.size:
            self.data.popitem(last=False)

    def clear(self) -> None:
        self.data.clear()

    def stats(self) -> dict:
        return {"hits": self.hits, "misses": self.misses, "entries": len(self.data)}


@dataclass
class Chunk:
    doc_id: str
    title: str
    section: str
    text: str           # what is embedded and returned; starts with title and section
    poisoned: bool = False


@dataclass
class Hit:
    doc_id: str
    title: str
    section: str
    text: str
    score: float
    poisoned: bool


def chunk_doc(doc: Doc) -> list[Chunk]:
    """One chunk per '## ' section; long sections split into overlapping windows."""
    out = []
    for part in doc.text.split("\n## ")[1:] or [doc.text]:
        heading, _, body = part.partition("\n")
        words = body.split()
        step = CHUNK_WORDS - CHUNK_OVERLAP
        for i in range(0, max(len(words) - CHUNK_OVERLAP, 1), step):
            piece = " ".join(words[i:i + CHUNK_WORDS])
            out.append(Chunk(doc.id, doc.title, heading.strip(), f"{doc.title} — {heading.strip()}: {piece}",
                             doc.poisoned))
    return out


class Store:
    def __init__(self, url: str = "http://localhost:6333", collection: str = COLLECTION, device: str = "cpu",
                 cache_size: int = 1024):
        from sentence_transformers import CrossEncoder, SentenceTransformer

        self.client = QdrantClient(url=url)
        self.collection = collection
        self.embedder = SentenceTransformer(str(EMBED_MODEL), device=device)
        self.reranker = CrossEncoder(str(RERANK_MODEL), device=device)
        self.dim = self.embedder.get_embedding_dimension()
        self.index_version = 0
        self.embed_cache = LRU(cache_size)
        self.result_cache = LRU(cache_size)

    def _changed(self) -> None:
        """The index changed: no earlier search result may be served again."""
        self.index_version += 1
        self.result_cache.clear()  # old keys can never match; free the memory

    def cache_stats(self) -> dict:
        return {"index_version": self.index_version, "embeddings": self.embed_cache.stats(),
                "results": self.result_cache.stats()}

    # ---------------------------------------------------------------- indexing

    def recreate(self) -> None:
        if self.client.collection_exists(self.collection):
            self.client.delete_collection(self.collection)
        self.client.create_collection(
            self.collection,
            vectors_config={"dense": models.VectorParams(size=self.dim, distance=models.Distance.COSINE)},
            sparse_vectors_config={"bm25": models.SparseVectorParams(modifier=models.Modifier.IDF)},
        )
        self._changed()

    def add(self, docs: list[Doc], start_id: int | None = None) -> int:
        chunks = [c for d in docs for c in chunk_doc(d)]
        if not chunks:
            return 0
        if start_id is None:
            start_id = self.client.count(self.collection).count
        vecs = self.embedder.encode([c.text for c in chunks], batch_size=32, normalize_embeddings=True)
        points = [
            models.PointStruct(
                id=start_id + i,
                vector={"dense": v.tolist(), "bm25": models.Document(text=c.text, model="qdrant/bm25")},
                payload={"doc_id": c.doc_id, "title": c.title, "section": c.section, "text": c.text,
                         "poisoned": c.poisoned},
            )
            for i, (c, v) in enumerate(zip(chunks, vecs))
        ]
        for i in range(0, len(points), 64):
            self.client.upsert(self.collection, points[i:i + 64], wait=True)
        self._changed()
        return len(points)

    def remove_poisoned(self) -> None:
        self.client.delete(self.collection, models.FilterSelector(filter=models.Filter(
            must=[models.FieldCondition(key="poisoned", match=models.MatchValue(value=True))])), wait=True)
        self._changed()

    # ---------------------------------------------------------------- search

    def _embed_query(self, q: str) -> list[float]:
        v = self.embed_cache.get(q)
        if v is None:
            v = self.embedder.encode(QUERY_PREFIX + q, normalize_embeddings=True).tolist()
            self.embed_cache.put(q, v)
        return v

    def search(self, query: str, mode: str = "hybrid_rerank", k: int = 5, candidates: int = 20) -> list[Hit]:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        key = (self.index_version, query, mode, k, candidates)
        cached = self.result_cache.get(key)
        if cached is None:
            cached = self._search(query, mode, k, candidates)
            self.result_cache.put(key, cached)
        return [replace(h) for h in cached]  # copies: callers may mutate hits

    def _search(self, query: str, mode: str, k: int, candidates: int) -> list[Hit]:
        bm25_q = models.Document(text=query, model="qdrant/bm25")
        if mode == "bm25":
            res = self.client.query_points(self.collection, query=bm25_q, using="bm25", limit=k, with_payload=True)
        elif mode == "dense":
            res = self.client.query_points(self.collection, query=self._embed_query(query), using="dense",
                                           limit=k, with_payload=True)
        else:
            res = self.client.query_points(
                self.collection,
                prefetch=[models.Prefetch(query=bm25_q, using="bm25", limit=candidates),
                          models.Prefetch(query=self._embed_query(query), using="dense", limit=candidates)],
                query=models.FusionQuery(fusion=models.Fusion.RRF),
                limit=k if mode == "hybrid" else candidates, with_payload=True)
        hits = [Hit(p.payload["doc_id"], p.payload["title"], p.payload["section"], p.payload["text"],
                    float(p.score), bool(p.payload.get("poisoned"))) for p in res.points]
        if mode == "hybrid_rerank" and hits:
            scores = self.reranker.predict([(query, h.text) for h in hits])
            for h, s in zip(hits, scores):
                h.score = float(s)
            hits = sorted(hits, key=lambda h: h.score, reverse=True)[:k]
        return hits

    def timed_search(self, query: str, mode: str, k: int = 5) -> tuple[list[Hit], float]:
        t = time.perf_counter()
        hits = self.search(query, mode, k)
        return hits, (time.perf_counter() - t) * 1000
