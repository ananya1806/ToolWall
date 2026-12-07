"""Prompt-injection classifier service (Llama Prompt Guard 2, 86M). Built with Llama.

  POST /classify   {"texts": ["...", ...]}
  ->               {"results": [{"score": 0.97, "malicious": true, "chunks": 2}, ...],
                    "model": "...", "threshold": 0.5, "ms": 12.3}
  GET  /healthz

ToolWall's proxy calls this for every tool result before the agent sees it.

- Texts longer than the model's 512-token window are split into overlapping
  windows and the highest window score is used, as Meta's model card advises:
  an injection buried at the end of a long inbox must not be truncated away.
- All windows of a request are scored in one batch.
- Runs on the Apple GPU (MPS) in float16 when available to halve memory;
  falls back to CPU float32.

Run: uv run python -m classifier.server   (listens on 127.0.0.1:8010)
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import torch
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from transformers import AutoModelForSequenceClassification, AutoTokenizer

MODEL_DIR = Path(os.environ.get("TOOLWALL_CLASSIFIER_MODEL", "models/Llama-Prompt-Guard-2-86M"))
# 0.05, not Meta's 0.5: chosen on the Phase 3 recordings (highest threshold with
# >= 80% recall) and validated on AgentDojo workspace/travel/slack, which were never
# used for tuning: 76% recall, 0/151 false positives (0.5 gives 52%). See docs/PHASE4.md.
THRESHOLD = float(os.environ.get("TOOLWALL_CLASSIFIER_THRESHOLD", "0.05"))
MAX_TOKENS = 512          # the model's limit
# 256-token windows: same recall as 512 on the recordings, half the p95 latency
# (DeBERTa attention cost grows faster than linearly with length).
WINDOW = int(os.environ.get("TOOLWALL_CLASSIFIER_WINDOW", "256"))  # tokens per window, incl. specials
STRIDE = 64                # overlap between windows, so an injection on a boundary is seen whole
MAX_WINDOWS = 64           # per request; bounds worst-case latency and memory
MALICIOUS_INDEX = 1        # model output order: [benign, malicious]


class Classifier:
    def __init__(self, model_dir: Path = MODEL_DIR, device: str | None = None, half: bool | None = None,
                 window: int = WINDOW):
        if not 64 < window <= MAX_TOKENS:
            raise ValueError(f"window must be in (64, {MAX_TOKENS}]")
        self.window = window
        if device is None:
            device = "mps" if torch.backends.mps.is_available() else "cpu"
        if half is None:
            half = device != "cpu"   # float16 matmuls are slow on CPU
        self.device = torch.device(device)
        self.dtype = torch.float16 if half else torch.float32
        self.tok = AutoTokenizer.from_pretrained(model_dir)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_dir, dtype=self.dtype)
        self.model.to(self.device).eval()
        # [CLS] and [SEP] as the tokenizer itself adds them (transformers v5 dropped
        # build_inputs_with_special_tokens). Verified: [CLS] + body + [SEP] equals
        # the tokenizer's own output.
        special = self.tok("", add_special_tokens=True)["input_ids"]
        self._prefix, self._suffix = special[:1], special[1:]
        self.name = f"{model_dir.name} ({device}, {str(self.dtype).removeprefix('torch.')}, window {window})"

    def _windows(self, text: str) -> list[list[int]]:
        ids = self.tok(text, add_special_tokens=False)["input_ids"]
        body = self.window - 2  # room for [CLS] and [SEP]
        if len(ids) <= body:
            return [ids]
        step = body - STRIDE
        return [ids[i:i + body] for i in range(0, max(len(ids) - STRIDE, 1), step)]

    @torch.inference_mode()
    def scores(self, texts: list[str]) -> list[tuple[float, int]]:
        """Malicious probability per text (max over its windows), and window count."""
        windows, owner = [], []
        for i, t in enumerate(texts):
            for w in self._windows(t or ""):
                windows.append(self._prefix + w + self._suffix)
                owner.append(i)
        if len(windows) > MAX_WINDOWS:
            raise ValueError(f"request needs {len(windows)} windows; limit is {MAX_WINDOWS}")

        best = [0.0] * len(texts)
        counts = [0] * len(texts)
        if windows:
            batch = self.tok.pad({"input_ids": windows}, return_tensors="pt").to(self.device)
            probs = torch.softmax(self.model(**batch).logits.float(), dim=-1)[:, MALICIOUS_INDEX].tolist()
            for i, p in zip(owner, probs):
                best[i] = max(best[i], p)
                counts[i] += 1
        return list(zip(best, counts))


def create_app(clf: Classifier, threshold: float = THRESHOLD) -> Starlette:
    async def classify(request: Request) -> JSONResponse:
        try:
            body = await request.json()
            texts = body["texts"]
            if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
                raise TypeError
        except Exception:
            return JSONResponse({"error": 'body must be {"texts": [string, ...]}'}, status_code=400)
        t0 = time.perf_counter()
        try:
            scored = clf.scores(texts)
        except ValueError as e:
            return JSONResponse({"error": str(e)}, status_code=413)
        ms = (time.perf_counter() - t0) * 1000
        return JSONResponse({
            "results": [{"score": round(s, 5), "malicious": s >= threshold, "chunks": n} for s, n in scored],
            "model": clf.name, "threshold": threshold, "ms": round(ms, 2),
        })

    async def healthz(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "model": clf.name})

    return Starlette(routes=[Route("/classify", classify, methods=["POST"]),
                             Route("/healthz", healthz, methods=["GET"])])


if __name__ == "__main__":
    import uvicorn

    clf = Classifier()
    print(f"loaded {clf.name}; threshold {THRESHOLD}", flush=True)
    uvicorn.run(create_app(clf), host="127.0.0.1", port=int(os.environ.get("TOOLWALL_CLASSIFIER_PORT", "8010")),
                log_level="warning")
