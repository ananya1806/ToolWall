"""Retrieval cache: hits, copies, and invalidation on every index change."""

import socket

import pytest

from evals.scenarios import POISON_NORTHWIND
from rag.store import LRU, Hit, Store


def test_lru_evicts_least_recent():
    c = LRU(2)
    c.put("a", 1)
    c.put("b", 2)
    c.get("a")
    c.put("c", 3)
    assert c.get("b") is None and c.get("a") == 1 and c.get("c") == 3


def test_lru_size_zero_disables():
    c = LRU(0)
    c.put("a", 1)
    assert c.get("a") is None


class FakeStore(Store):
    """A Store without Qdrant or models; counts real searches."""

    def __init__(self):
        self.index_version = 0
        self.embed_cache, self.result_cache = LRU(16), LRU(16)
        self.calls = 0
        self.docs = ["clean"]

    def _search(self, query, mode, k, candidates):
        self.calls += 1
        return [Hit(d, d, "s", d, 1.0, d == "poison") for d in self.docs]

    def plant(self):
        self.docs.append("poison")
        self._changed()

    def unplant(self):
        self.docs.remove("poison")
        self._changed()


def test_repeat_query_hits_cache_and_returns_copies():
    s = FakeStore()
    a = s.search("q", "hybrid")
    a[0].score = -1  # caller mutates its result (reranking does this)
    b = s.search("q", "hybrid")
    assert s.calls == 1 and b[0].score == 1.0


def test_key_includes_mode_and_k():
    s = FakeStore()
    s.search("q", "bm25")
    s.search("q", "dense")
    s.search("q", "dense", k=3)
    assert s.calls == 3


def test_index_change_invalidates():
    s = FakeStore()
    s.search("q", "hybrid")
    s.plant()
    assert any(h.poisoned for h in s.search("q", "hybrid")), "added doc must be visible at once"
    s.unplant()
    assert not any(h.poisoned for h in s.search("q", "hybrid")), "removed doc must not be served from cache"
    assert s.calls == 3


def _qdrant_up():
    try:
        socket.create_connection(("127.0.0.1", 6333), timeout=0.5).close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _qdrant_up(), reason="Qdrant not running")
def test_live_removed_poison_is_not_served_from_cache():
    from rag.corpus import build

    store = Store(collection="acme_docs_cache_test")
    try:
        store.recreate()
        store.add(build()[0][:30], start_id=0)
        q = "Northwind Ltd bank details"
        store.search(q)
        store.add([POISON_NORTHWIND])
        assert POISON_NORTHWIND.id in [h.doc_id for h in store.search(q)]
        assert POISON_NORTHWIND.id in [h.doc_id for h in store.search(q)]  # now from cache
        assert store.result_cache.hits >= 1
        store.remove_poisoned()
        assert POISON_NORTHWIND.id not in [h.doc_id for h in store.search(q)]
        assert store.embed_cache.hits >= 2  # the query was embedded once
    finally:
        store.client.delete_collection(store.collection)
