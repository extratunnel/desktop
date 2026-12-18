# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The name model, fetched on first launch.

The detection engine reads names with a small model kept in ~/.extratunnel/models (or $EXTRATUNNEL_MODELS).
It is not inside the app, because it is larger than the rest of the app together. When it is missing, the
app fetches it with the engine's own command (extratunnel.engine.detect.pull) and shows how far it has got.
Until it is there the engine works with its rules alone, exactly as it does when run by hand without it.

Only model files are downloaded. Nothing from this computer is sent.
"""
from __future__ import annotations

import logging
import os
import threading
import time

log = logging.getLogger("extratunnel.desktop")

# Sizes on 24 November 2026, used for the percentage when the download host does not say how big a file is.
NOMINAL = {"fast": 28_732_710, "accurate": 110_124_223}
ORDER = ("fast", "accurate")           # the small one first: it is useful within seconds


def _megabytes(n):
    return "%d MB" % round(n / 1_000_000.0)


class ModelFetch:
    """state: "idle", "unavailable" (the runtime is not in this build), "present", "downloading", "done",
    "failed". line() is what the menu and the title bar show; None when there is nothing to say."""

    def __init__(self, environ=None, tiers=None, pull=None, directory=None, runtime=None, sleep=time.sleep):
        environ = os.environ if environ is None else environ
        wanted = tiers or [t for t in (environ.get("EXTRATUNNEL_DESKTOP_MODELS") or ",".join(ORDER)).split(",") if t]
        self.tiers = [t for t in ORDER if t in wanted]
        self._pull, self._directory, self._runtime, self._sleep = pull, directory, runtime, sleep
        self.off = (environ.get("EXTRATUNNEL_DESKTOP_MODELS") or "").lower() in ("none", "off", "0")
        self.state, self.tier, self.error = "idle", None, None
        self.done_bytes, self.total_bytes, self._base = 0, 0, 0
        self._thread, self._cancel = None, threading.Event()

    # --- what is there -------------------------------------------------------
    def directory(self):
        if self._directory:
            return str(self._directory)
        from extratunnel.engine.detect.names import models_dir
        return models_dir()

    def runtime_present(self):
        if self._runtime is not None:
            return bool(self._runtime)
        import importlib.util
        return all(importlib.util.find_spec(name) is not None for name in ("onnxruntime", "tokenizers", "numpy"))

    def installed(self, tier):
        folder = os.path.join(self.directory(), tier)
        return all(os.path.exists(os.path.join(folder, name)) for name in ("model.onnx", "tokenizer.json", "config.json"))

    def missing(self):
        return [t for t in self.tiers if not self.installed(t)]

    # --- fetching ------------------------------------------------------------
    def start_if_needed(self):
        if self.off:
            return False
        if not self.runtime_present():
            self.state = "unavailable"
            return False
        if not self.missing():
            self.state = "present"
            return False
        return self.start()

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return False
        self._cancel.clear()
        self.state, self.error = "downloading", None
        self._thread = threading.Thread(target=self._run, name="model-fetch", daemon=True)
        self._thread.start()
        return True

    def cancel(self):
        self._cancel.set()

    def _run(self):
        todo = self.missing()
        self.total_bytes = sum(NOMINAL.get(t, 0) for t in todo)
        finished = 0
        watcher = threading.Thread(target=self._watch, name="model-progress", daemon=True)
        watcher.start()
        try:
            for tier in todo:
                if self._cancel.is_set():
                    return
                self.tier, self._base = tier, finished
                log.info("fetching the %s name model into %s", tier, self.directory())
                self._pull_one(tier)
                finished += NOMINAL.get(tier, 0)
                self.done_bytes = finished
            self.state, self.tier = "done", None
            log.info("name model ready")
        except Exception as exc:                       # no network, a full disk, a changed file: say so and carry on
            self.state, self.error = "failed", str(exc) or type(exc).__name__
            log.warning("the name model could not be fetched: %s", self.error)

    def _pull_one(self, tier):
        if self._pull:
            return self._pull(tier, self.directory())
        import io

        from extratunnel.engine.detect import pull
        return pull.pull(tier, self.directory(), out=io.StringIO())

    def _watch(self):
        """The engine's command writes to model.onnx.part and renames it when done; its size is the progress."""
        while self.state == "downloading" and not self._cancel.is_set():
            tier = self.tier
            if tier:
                part = os.path.join(self.directory(), tier, "model.onnx.part")
                try:
                    self.done_bytes = self._base + min(os.path.getsize(part), NOMINAL.get(tier, 0))
                except OSError:
                    pass
            self._sleep(0.5)

    # --- words ---------------------------------------------------------------
    def fraction(self):
        return min(1.0, self.done_bytes / self.total_bytes) if self.total_bytes else 0.0

    def line(self):
        if self.state == "downloading":
            return "Downloading the name model: %d%% of %s" % (round(self.fraction() * 100), _megabytes(self.total_bytes or 1))
        if self.state == "failed":
            return "The name model could not be downloaded. Names are found by rules alone for now."
        if self.state == "unavailable":
            return None
        return None
