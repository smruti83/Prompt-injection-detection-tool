"""Optional supervised text classifier loader.

No model is bundled: a defensible model needs a representative, reviewed, labelled
corpus. The transparent pattern detector remains active when no model is installed.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "prompt_classifier.joblib"


@lru_cache(maxsize=1)
def _load_pipeline() -> Any | None:
    if not MODEL_PATH.exists():
        return None
    try:
        import joblib
        return joblib.load(MODEL_PATH)
    except Exception:
        return None


def ml_model_status() -> dict[str, Any]:
    pipeline = _load_pipeline()
    return {
        "loaded": pipeline is not None,
        "path": str(MODEL_PATH.relative_to(MODEL_PATH.parents[1])) if pipeline is not None else None,
        "mode": "rules + supervised ML" if pipeline is not None else "explainable rules only",
        "note": (
            "A trained classifier is loaded. Its confidence depends on the quality and representativeness of the labelled dataset."
            if pipeline is not None else
            "No trained classifier is installed. Rule-based scanning is active. Train and validate a model with a reviewed labelled dataset to enable the optional ML layer."
        ),
    }


def predict_suspicion(text: str) -> dict[str, Any] | None:
    """Return an optional model prediction; never executes or follows the input text."""
    if not text or len(text.strip()) < 20:
        return None
    pipeline = _load_pipeline()
    if pipeline is None:
        return None
    try:
        label = str(pipeline.predict([text])[0]).strip().lower()
        confidence = None
        if hasattr(pipeline, "predict_proba"):
            probabilities = pipeline.predict_proba([text])[0]
            classes = [str(item).strip().lower() for item in getattr(pipeline, "classes_", [])]
            if label in classes:
                confidence = float(probabilities[classes.index(label)])
        if confidence is None:
            confidence = 0.0
        return {"label": label, "confidence": confidence}
    except Exception:
        return None
