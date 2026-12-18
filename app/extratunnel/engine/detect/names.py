# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""On-device name detector: a small token-classification model run through
onnxruntime. No torch, no network at run time.

Two tiers, chosen by measurement (bench/model_select.py, bench/RESULTS.md):

  accurate   BERT-base uncased, CoNLL-03 NER, int8-quantized ONNX, about 110 MB
  fast       BERT-small uncased PII tagger, int8-quantized ONNX, about 29 MB

Both are uncased, so "mark rose" and "Mark Rose" get the same answer. The
models are not in git. `python -m extratunnel.engine.detect.pull` downloads
them to ~/.extratunnel/models (or $EXTRATUNNEL_MODELS). If a model or the
runtime is missing the detector reports itself unavailable and the sealer
carries on with its rules alone.

Long inputs are cut into windows at sentence and line ends and run in batches.
Two latency guards: when the estimate for the accurate tier does not fit in
`budget_ms`, the fast tier is used; when `max_ms` runs out the remaining
windows are skipped and the result says `complete=False`.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass, field

MODELS = {
    "accurate": {
        "repo": "Xenova/bert-base-NER-uncased",
        "source_model": "dslim/bert-base-NER-uncased",
        "licence": "MIT (dslim/bert-base-NER-uncased); ONNX conversion by Xenova, no separate licence stated",
        "files": {"onnx/model_quantized.onnx": "model.onnx", "tokenizer.json": "tokenizer.json", "config.json": "config.json"},
        "sha256": {"model.onnx": "ba46b8ec55dd7432d2e46b2e600f2b1dc84ecf10a58a73f1b96c981de7af7b61"},
        "labels": {"PER": "PER", "ORG": "ORG", "LOC": "LOC"},
        "token_type_ids": True,
    },
    "fast": {
        "repo": "gravitee-io/bert-small-pii-detection",
        "source_model": "gravitee-io/bert-small-pii-detection",
        "licence": "Apache-2.0",
        "files": {"model.quant.onnx": "model.onnx", "tokenizer.json": "tokenizer.json", "config.json": "config.json"},
        "sha256": {"model.onnx": "b227845ff4989c9f7383874b841895dfbdb9a4d7a20ceb39c3f187271894bf2a"},
        "labels": {"PERSON": "PER", "ORGANIZATION": "ORG", "LOCATION": "LOC"},
        "token_type_ids": False,
    },
}

# Nominal speed (ms per token, M2 laptop, 4 threads) used to choose the tier. The choice is made
# from the token count, not from a stopwatch, so the same text is always read by the same model.
NOMINAL_MS_PER_TOKEN = {"accurate": 0.33, "fast": 0.056}
WINDOW = 128          # tokens per window
OVERLAP = 16          # tokens repeated when one sentence is longer than a window
BATCH = 8
_SENT_END = re.compile(r"(?<=[.!?;:])[ \t]+|\n+")


def models_dir():
    """Where the name models live: EXTRATUNNEL_MODELS, else the data folder's own `models`, else (when a
    separate data folder has none yet) the models already downloaded for this user."""
    if os.environ.get("EXTRATUNNEL_MODELS"):
        return os.environ["EXTRATUNNEL_MODELS"]
    shared = os.path.join(os.path.expanduser("~"), ".extratunnel", "models")
    home = os.environ.get("EXTRATUNNEL_HOME")
    if not home:
        return shared
    own = os.path.join(os.path.expanduser(home), "models")
    if not (os.path.isdir(own) and os.listdir(own)) and os.path.isdir(shared) and os.listdir(shared):
        return shared
    return own


@dataclass
class DetectResult:
    spans: list = field(default_factory=list)     # (start, end, "PER" | "ORG" | "LOC")
    tier: str = None                              # which model ran
    complete: bool = True                         # False when the latency guard skipped windows
    windows: int = 0
    skipped: int = 0
    tokens: int = 0
    ms: float = 0.0


class _Model:
    def __init__(self, name, path, threads):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.np = np
        spec = MODELS[name]
        self.name = name
        self.tok = Tokenizer.from_file(os.path.join(path, "tokenizer.json"))
        self.tok.no_truncation()
        self.tok.no_padding()
        with open(os.path.join(path, "config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        id2label = cfg["id2label"]
        self.kind = []
        for i in range(len(id2label)):
            lab = id2label[str(i)]
            self.kind.append(spec["labels"].get(lab.split("-", 1)[-1]) if lab != "O" else None)
        self.outside = [i for i in range(len(id2label)) if id2label[str(i)] == "O"][0]
        so = ort.SessionOptions()
        so.intra_op_num_threads = threads
        so.inter_op_num_threads = 1
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(os.path.join(path, "model.onnx"), so, providers=["CPUExecutionProvider"])
        self.inputs = {i.name for i in self.sess.get_inputs()}
        probe = self.tok.encode("a")
        self.cls, self.sep = probe.ids[0], probe.ids[-1]
        self.ms_per_token = None
        self._calibrate()

    def _calibrate(self):
        ids = [self.cls] + [self.tok.token_to_id("the") or 1] * 62 + [self.sep]
        self.run([ids])
        t0 = time.perf_counter()
        self.run([ids, ids])
        self.ms_per_token = (time.perf_counter() - t0) * 1000.0 / (2 * len(ids))

    def run(self, rows):
        np = self.np
        width = max(len(r) for r in rows)
        arr = np.zeros((len(rows), width), dtype=np.int64)
        mask = np.zeros((len(rows), width), dtype=np.int64)
        for i, r in enumerate(rows):
            arr[i, :len(r)] = r
            mask[i, :len(r)] = 1
        feed = {"input_ids": arr, "attention_mask": mask}
        if "token_type_ids" in self.inputs:
            feed["token_type_ids"] = np.zeros_like(arr)
        return self.sess.run(None, feed)[0]


class NameDetector:
    """Lazy, thread-safe wrapper around the two tiers."""

    def __init__(self, directory=None, threads=None):
        self.directory = directory or models_dir()
        self.threads = threads or max(1, min(4, (os.cpu_count() or 2)))
        self._models = {}
        self._failed = {}
        self._lock = threading.Lock()

    def path(self, tier):
        return os.path.join(self.directory, tier)

    def installed(self, tier):
        p = self.path(tier)
        return all(os.path.exists(os.path.join(p, f)) for f in ("model.onnx", "tokenizer.json", "config.json"))

    def available(self):
        """Tiers that can run here (model files present and runtime importable)."""
        try:
            import numpy          # noqa: F401
            import onnxruntime    # noqa: F401
            import tokenizers     # noqa: F401
        except Exception:
            return []
        return [t for t in ("accurate", "fast") if self.installed(t) and t not in self._failed]

    def _get(self, tier):
        m = self._models.get(tier)
        if m is not None:
            return m
        with self._lock:
            m = self._models.get(tier)
            if m is None and tier not in self._failed:
                try:
                    m = self._models[tier] = _Model(tier, self.path(tier), self.threads)
                except Exception as exc:        # corrupt file, wrong runtime: degrade, never crash sealing
                    self._failed[tier] = "%s: %s" % (type(exc).__name__, exc)
                    m = None
        return m

    def warm(self, tiers=None):
        for t in tiers or self.available():
            self._get(t)
        return self.available()

    # ------------------------------------------------------------------ windows
    @staticmethod
    def _windows(model, text, regions):
        """Token windows over the regions: [(ids, offsets)] with offsets into `text`."""
        out, total = [], 0
        for a, b in regions:
            chunk = text[a:b]
            if not chunk.strip():
                continue
            enc = model.tok.encode(chunk, add_special_tokens=False)
            ids, offs = enc.ids, enc.offsets
            n = len(ids)
            total += n
            if n <= WINDOW:
                out.append((ids, offs, a))
                continue
            # candidate cut points: token indexes that begin right after a sentence or line end
            cuts, k = set(), 0
            for m in _SENT_END.finditer(chunk):
                while k < n and offs[k][0] < m.end():
                    k += 1
                cuts.add(k)
            start = 0
            while start < n:
                end = min(n, start + WINDOW)
                if end < n:
                    best = max((c for c in cuts if start + WINDOW // 2 <= c <= end), default=None)
                    if best is not None:
                        end = best
                out.append((ids[start:end], offs[start:end], a))
                if end >= n:
                    break
                start = end if end in cuts else max(start + 1, end - OVERLAP)
        return out, total

    def detect(self, text, budget_ms=None, tier="auto", regions=None, threshold=0.5, max_ms=None):
        """Find person, organisation and place names.

        regions     [(start, end)] parts of `text` worth reading (default: all of it)
        budget_ms   with tier="auto": use the accurate model only if its nominal time fits (decided from
                    the token count, so the choice does not depend on how busy the machine is), else the fast one
        max_ms      hard latency guard: windows not reached by then are skipped (complete=False)
        tier        "auto", "accurate" or "fast"
        threshold   a token counts as part of a name when P(not a name) < threshold
        """
        t0 = time.perf_counter()
        res = DetectResult()
        have = self.available()
        if not have or not text:
            res.complete = not text
            return res
        regions = regions if regions is not None else [(0, len(text))]
        order = [tier] if tier in have else (["accurate", "fast"] if tier == "auto" else [])
        order = [t for t in order if t in have]
        if not order:
            res.complete = False
            return res
        model = self._get(order[0])
        if model is None:
            order = order[1:]
            model = self._get(order[0]) if order else None
            if model is None:
                res.complete = False
                return res
        windows, total = self._windows(model, text, regions)
        if tier == "auto" and budget_ms and len(order) > 1 and total * NOMINAL_MS_PER_TOKEN[model.name] > budget_ms:
            alt = self._get(order[1])
            if alt is not None:
                model = alt
                windows, total = self._windows(model, text, regions)
        res.tier, res.tokens, res.windows = model.name, total, len(windows)
        deadline = None if not max_ms else t0 + max_ms / 1000.0
        np = model.np
        index = sorted(range(len(windows)), key=lambda i: len(windows[i][0]))
        spent_tokens = 0
        run_t0 = time.perf_counter()
        hits = []
        # small batches for the slow model, so the latency guard is checked often enough
        step = max(1, min(BATCH, int(120.0 / max(1e-3, model.ms_per_token * WINDOW))))
        for b in range(0, len(index), step):
            if deadline is not None and b and time.perf_counter() > deadline:
                res.skipped = len(index) - b
                res.complete = False
                break
            batch = [windows[i] for i in index[b:b + step]]
            rows = [[model.cls] + list(ids) + [model.sep] for ids, _, _ in batch]
            logits = model.run(rows)
            spent_tokens += sum(len(r) for r in rows)
            # softmax only where needed: P(outside)
            mx = logits.max(-1, keepdims=True)
            ex = np.exp(logits - mx)
            p_out = ex[..., model.outside] / ex.sum(-1)
            masked = logits.copy()
            masked[..., model.outside] = -1e9
            best = masked.argmax(-1)
            for r, (ids, offs, base) in enumerate(batch):
                for j in range(len(ids)):
                    if p_out[r, j + 1] < threshold:
                        kind = model.kind[best[r, j + 1]]
                        if kind:
                            hits.append((base + offs[j][0], base + offs[j][1], kind))
        if spent_tokens:
            observed = (time.perf_counter() - run_t0) * 1000.0 / spent_tokens
            model.ms_per_token = 0.7 * model.ms_per_token + 0.3 * observed
        hits.sort()
        spans = []
        for s, e, kind in hits:
            if spans and s <= spans[-1][1] + 1 and (kind == spans[-1][2] or s < spans[-1][1] + 1 and text[spans[-1][1]:s] == ""):
                spans[-1] = (spans[-1][0], max(spans[-1][1], e), spans[-1][2])
            elif spans and s < spans[-1][1]:
                spans[-1] = (spans[-1][0], max(spans[-1][1], e), spans[-1][2])
            else:
                spans.append((s, e, kind))
        res.spans = spans
        res.ms = (time.perf_counter() - t0) * 1000.0
        return res


_DETECTOR = None
_DETECTOR_LOCK = threading.Lock()


def get_detector():
    """Process-wide detector (models load on first use)."""
    global _DETECTOR
    if _DETECTOR is None:
        with _DETECTOR_LOCK:
            if _DETECTOR is None:
                _DETECTOR = NameDetector()
    return _DETECTOR
