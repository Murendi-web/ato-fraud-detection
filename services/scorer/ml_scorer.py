"""
ML Scorer — ONNX inference wrapper.

The model is loaded once at startup into a thread pool executor.
Inference runs off the async event loop to avoid blocking.

Expected ONNX:
  input:  float32 (1, N_FEATURES)
  output: [labels, probabilities]  — standard sklearn/LightGBM export
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import structlog

from services.config import get_settings
from services.models import EnrichedFeatures, MLScore

log = structlog.get_logger()
settings = get_settings()

# MUST match ml/training/train.py FEATURE_NAMES in the same order
FEATURE_NAMES: list[str] = [
    "failed_attempts_proxy",   # failed_last_1h used as proxy
    "is_vpn",
    "is_proxy",
    "is_tor",
    "ip_abuse_score",
    "is_new_device",
    "is_new_ip",
    "is_high_risk_country",
    "logins_last_1h",
    "logins_last_24h",
    "failed_last_1h",
    "time_since_last_login_s",
    "typing_speed_cps",
    "mouse_entropy",
    "time_to_submit_ms",
]


class MLScorer:
    def __init__(self, model_path: str) -> None:
        self._model_path = Path(model_path)
        self._session = None
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="onnx")
        self.is_ready = False

    async def startup(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(self._executor, self._load)

    def _load(self) -> None:
        if not self._model_path.exists():
            log.warning(
                "onnx_model_not_found",
                path=str(self._model_path),
                hint="Run: python ml/training/train.py",
            )
            return

        try:
            import onnxruntime as rt

            opts = rt.SessionOptions()
            opts.intra_op_num_threads = 1
            opts.inter_op_num_threads = 1

            self._session = rt.InferenceSession(
                str(self._model_path),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            self.is_ready = True
            log.info("onnx_loaded", path=str(self._model_path), version=settings.model_version)
        except Exception as e:
            log.error("onnx_load_error", error=str(e))

    async def score(self, features: EnrichedFeatures) -> MLScore:
        if not self.is_ready:
            return self._heuristic(features)

        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._executor, self._infer, features)

    def _infer(self, features: EnrichedFeatures) -> MLScore:
        vec = self._vectorize(features)
        input_name = self._session.get_inputs()[0].name
        prob_name = self._session.get_outputs()[1].name

        outputs = self._session.run([prob_name], {input_name: vec})
        # outputs[0] shape: (1, 2) → [prob_legit, prob_fraud]
        prob_fraud = float(outputs[0][0][1])

        return MLScore(
            probability=prob_fraud,
            score=int(round(prob_fraud * 100)),
            model_version=settings.model_version,
        )

    def _vectorize(self, f: EnrichedFeatures) -> np.ndarray:
        vec = [
            f.failed_last_1h,
            int(f.is_vpn),
            int(f.is_proxy),
            int(f.is_tor),
            f.ip_abuse_score,
            int(f.is_new_device),
            int(f.is_new_ip),
            int(f.is_high_risk_country),
            f.logins_last_1h,
            f.logins_last_24h,
            f.failed_last_1h,
            min(f.time_since_last_login_s, 365 * 86400),
            f.typing_speed_cps,
            f.mouse_entropy,
            f.time_to_submit_ms,
        ]
        return np.array([vec], dtype=np.float32)

    def _heuristic(self, f: EnrichedFeatures) -> MLScore:
        """
        Fallback when no ONNX model is present (dev/test environments).
        Keeps the system functional without a trained model.
        """
        s = 0
        s += min(f.failed_last_1h * 6, 30)
        s += 15 if f.is_vpn else 0
        s += 10 if f.is_proxy else 0
        s += 20 if f.is_tor else 0
        s += 25 if (f.is_new_device and f.is_new_ip) else 0
        s += 20 if f.is_high_risk_country else 0
        s += 30 if f.typing_speed_cps > 10 else 0
        s += 20 if f.mouse_entropy < 0.1 else 0
        s += 15 if f.time_to_submit_ms < 500 else 0
        s = min(s, 100)

        return MLScore(
            probability=s / 100,
            score=s,
            model_version="heuristic-fallback",
        )
