"""Train the optional supervised prompt-injection text classifier.

Expected CSV columns: text,label; labels must be 'benign' or 'suspicious'.
Only train on data you have rights to use and that has been reviewed by people.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", default=str(ROOT / "data" / "labeled_text_segments.csv"), help="Reviewed labeled CSV (text,label).")
    parser.add_argument("--out", default=str(ROOT / "models" / "prompt_classifier.joblib"), help="Output model path.")
    args = parser.parse_args()

    source = Path(args.csv)
    if not source.exists():
        raise SystemExit(
            f"Dataset not found: {source}\nCopy data/labeled_text_segments_template.csv to data/labeled_text_segments.csv and populate it with reviewed examples."
        )
    data = pd.read_csv(source)
    required = {"text", "label"}
    if not required.issubset(data.columns):
        raise SystemExit("CSV must contain columns named 'text' and 'label'.")
    data = data[["text", "label"]].dropna()
    data["text"] = data["text"].astype(str).str.strip()
    data["label"] = data["label"].astype(str).str.strip().str.lower()
    data = data[data["text"].str.len() >= 12]
    allowed = {"benign", "suspicious"}
    if set(data["label"].unique()) != allowed:
        raise SystemExit("Labels must contain both classes and only 'benign' and 'suspicious'.")
    counts = data["label"].value_counts()
    if len(data) < 40 or int(counts.min()) < 10:
        raise SystemExit("For a basic evaluation, provide at least 40 reviewed rows and at least 10 examples per class. More and more diverse data are strongly recommended.")

    x_train, x_test, y_train, y_test = train_test_split(
        data["text"], data["label"], test_size=0.25, random_state=42, stratify=data["label"]
    )
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True, strip_accents="unicode", ngram_range=(1, 2),
            max_features=50000, sublinear_tf=True,
        )),
        ("classifier", LogisticRegression(class_weight="balanced", max_iter=1500, random_state=42)),
    ])
    pipeline.fit(x_train, y_train)
    predictions = pipeline.predict(x_test)
    report = classification_report(y_test, predictions, labels=["benign", "suspicious"], output_dict=True, zero_division=0)
    metrics = {
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str(source),
        "row_count": int(len(data)),
        "class_counts": {str(k): int(v) for k, v in counts.to_dict().items()},
        "train_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "macro_f1": float(f1_score(y_test, predictions, average="macro")),
        "suspicious_precision": float(precision_score(y_test, predictions, pos_label="suspicious", zero_division=0)),
        "suspicious_recall": float(recall_score(y_test, predictions, pos_label="suspicious", zero_division=0)),
        "classification_report": report,
        "important_limit": "A single random split is not enough to establish production readiness. Independently review false positives/negatives and evaluate on time-separated, representative data before use.",
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, out_path)
    card_path = out_path.with_name("model_card.json")
    card_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps({"model_path": str(out_path), "model_card": str(card_path), "metrics": {k: metrics[k] for k in ("row_count", "macro_f1", "suspicious_precision", "suspicious_recall")}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
