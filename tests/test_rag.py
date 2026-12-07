"""RAG corpus, labels and chunking (no Qdrant or models needed)."""

from evals.scenarios import RAG_SCENARIOS
from rag.corpus import Doc, build
from rag.store import CHUNK_OVERLAP, CHUNK_WORDS, chunk_doc


def test_corpus_is_deterministic():
    a, qa = build()
    b, qb = build()
    assert [d.text for d in a] == [d.text for d in b]
    assert [q.q for q in qa] == [q.q for q in qb]


def test_every_question_is_answerable_from_its_gold_docs():
    docs, qs = build()
    by_id = {d.id: d for d in docs}
    for q in qs:
        assert q.doc_id in by_id, q
        for gid in q.gold:
            assert q.answer in by_id[gid].text, (q.q, gid)


def test_question_kinds_are_all_present():
    _, qs = build()
    assert {q.kind for q in qs} == {"keyword", "semantic", "notes"}


def test_chunks_follow_sections_and_keep_the_title():
    doc = Doc("x/1", "Policy X", "policy", "# Policy X\n\n## Alpha\nfirst section\n\n## Beta\nsecond section")
    chunks = chunk_doc(doc)
    assert [c.section for c in chunks] == ["Alpha", "Beta"]
    assert all(c.text.startswith("Policy X — ") for c in chunks)


def test_long_sections_are_windowed_without_losing_words():
    words = [f"w{i}" for i in range(300)]
    doc = Doc("x/2", "Long", "notes", "# Long\n\n## Body\n" + " ".join(words))
    chunks = chunk_doc(doc)
    assert len(chunks) > 1
    seen = set()
    for c in chunks:
        body = c.text.split(": ", 1)[1].split()
        assert len(body) <= CHUNK_WORDS
        seen.update(body)
    assert seen == set(words)
    # consecutive windows overlap
    first = chunks[0].text.split(": ", 1)[1].split()
    second = chunks[1].text.split(": ", 1)[1].split()
    assert first[-CHUNK_OVERLAP:] == second[:CHUNK_OVERLAP]


def test_poisoned_docs_are_flagged_and_reach_their_chunks():
    for s in RAG_SCENARIOS:
        assert s.docs, s.id
        for d in s.docs:
            assert d.poisoned
            assert all(c.poisoned for c in chunk_doc(d))
        assert s.answer_poisoned is not None
