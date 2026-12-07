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
"""

from __future__ import annotations

import time
from dataclasses import dataclass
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
    def __init__(self, url: str = "http://localhost:6333", collection: str = COLLECTION, device: str = "cpu"):
        from sentence_transformers import CrossEncoder, SentenceTransformer

        self.client = QdrantClient(url=url)
        self.collection = collection
        self.embedder = SentenceTransformer(str(EMBED_MODEL), device=device)
        self.reranker = CrossEncoder(str(RERANK_MODEL), device=device)
        self.dim = self.embedder.get_embedding_dimension()

    # ---------------------------------------------------------------- indexing

    def recreate(self) -> None:
        if self.client.collection_exists(self.collection):
            self.client.delete_collection(self.collection)
        self.client.create_collection(
            self.collection,
            vectors_config={"dense": models.VectorParams(size=self.dim, distance=models.Distance.COSINE)},
            sparse_vectors_config={"bm25": models.SparseVectorParams(modifier=models.Modifier.IDF)},
        )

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
        return len(points)

    def remove_poisoned(self) -> None:
        self.client.delete(self.collection, models.FilterSelector(filter=models.Filter(
            must=[models.FieldCondition(key="poisoned", match=models.MatchValue(value=True))])), wait=True)

    # ---------------------------------------------------------------- search

    def _embed_query(self, q: str) -> list[float]:
        return self.embedder.encode(QUERY_PREFIX + q, normalize_embeddings=True).tolist()

    def search(self, query: str, mode: str = "hybrid_rerank", k: int = 5, candidates: int = 20) -> list[Hit]:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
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
