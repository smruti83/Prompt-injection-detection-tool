# ResumeShield AI

**Resume prompt-injection forensics and integrity review for PDF resumes.**

ResumeShield inspects a PDF's extracted page text, document metadata, XMP metadata, embedded image EXIF/text metadata, annotations, embedded files, and common active-content markers. It reports evidence with a transparent, weighted triage score and can create a separate sanitized copy.

> **Integrity note:** A finding is not proof that a candidate cheated or acted intentionally. Use findings for human review, not automatic rejection. This tool is not an ATS and does not decide who should be hired.

## Features

- Prompt-injection pattern checks for instructions such as “ignore previous instructions”, “do not read this resume”, and forced selection messages.
- Reads image EXIF tags including `ImageDescription` and string metadata in common embedded image formats.
- Scans PDF document and XMP metadata.
- Flags prompt-like text that is very small, near-white, or outside page boundaries.
- Reports PDF active-content markers and embedded attachments without executing them.
- Explainable risk score, JSON report export, and post-sanitization re-scan.
- Optional supervised ML layer (TF-IDF + Logistic Regression) with a training script; no unvalidated model is bundled.
- One-prompt workflow: ask to scan, or include “sanitize” / “clean” to scan and create a cleaned copy.
- Local-first: no LLM/API key and no uploaded PDF is sent to a third-party service by this app.
- Docker support and unit tests.

## Quick start (Windows / VS Code)

1. Install Python 3.11 or 3.12.
2. Open this folder in VS Code.
3. Create and activate a virtual environment:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

4. Install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

5. Start the app:

   ```powershell
   streamlit run app.py
   ```

6. Open the local URL shown in Terminal (usually `http://localhost:8501`), upload a PDF, and click **Run single-prompt workflow**.

## Single-prompt examples

**Scan only:**

> Scan this resume for hidden prompt injection, suspicious metadata, PDF active content, and integrity indicators. Show the evidence and a risk triage score.

**Scan and sanitize:**

> Scan for hidden prompt injection and resume-integrity indicators, then sanitize metadata and export a clean copy.

The natural-language box is an intentionally limited command interface, not an unrestricted agent. It maps supported cleaning words to a deterministic sanitizer. Instructions embedded inside the uploaded resume are treated as untrusted evidence and are never used as commands.

## CLI tests

```powershell
python -m pytest -q
```

## Docker

```bash
docker build -t resumeshield-ai .
docker run --rm -p 8501:8501 resumeshield-ai
```

## What sanitization does

- Creates a **new output file**, leaving the uploaded original untouched.
- Clears ordinary document metadata and XMP metadata where supported.
- Re-encodes embedded images to remove image metadata.
- Removes annotations and embedded attachments.
- Attempts to neutralize document-level/page-level auto-actions.
- Redacts known prompt-injection text only when it also has a strong hidden-text indicator (very small text, near-white text, or text outside page bounds).
- Re-scans the resulting PDF and shows remaining findings.

Sanitization is best-effort. Image re-encoding can change compression and appearance; annotations, attachments, and some PDF features may be removed. Review the cleaned PDF visually and keep the original. This version does not use OCR, so text rendered only as pixels may not be detected. Some active-content constructs can be complex; a remaining marker requires review.

## Optional ML training layer

The default app works with the explainable rule detector and does not pretend that a model has been trained. To enable the optional supervised model, prepare a reviewed dataset with columns `text,label`, where labels are exactly `benign` or `suspicious`. Use `data/labeled_text_segments_template.csv` as the schema example, and create `data/labeled_text_segments.csv` with at least 40 reviewed rows and 10 samples per class for the basic split check (a larger, diverse dataset is strongly recommended).

```powershell
python scripts/train_ml_classifier.py --csv data/labeled_text_segments.csv
```

This trains a TF-IDF + Logistic Regression pipeline, saves `models/prompt_classifier.joblib`, and writes `models/model_card.json` with holdout metrics. Restart Streamlit to load the model. The optional model can flag text segments not caught by explicit rules, but model confidence is not proof of prompt injection; inspect false positives and false negatives. A single random split is insufficient for production validation.

## Risk score

The 0–100 score is a rule-weighted triage score, **not a probability**, trained ML output, or finding of misconduct. Each finding explains the source location and evidence. Scores are capped for display and are intended to prioritize manual inspection.

## Production deployment checklist

Before exposing this app to the public internet: add authentication, request rate limits, per-user quotas, encrypted temporary storage, audit logging that excludes resume contents, dependency/image scanning, malware isolation, retention controls, and an explicit privacy notice. Do not retain uploaded resumes longer than operationally necessary. The built-in temporary-work directory is cleaned up at the end of a run, but production deployments should still test cleanup behavior on their hosting platform.

## Security test status

The current regression suite covers EXIF prompt-injection detection, hidden-text redaction, inert PDF active-content indicators, invalid/empty/oversized/password-protected/excessively long PDFs, and refusal to overwrite the original. It also applies basic image-size limits during metadata inspection and re-encoding. Run `python -m pytest -q` from the project root. See [`SECURITY_TEST_REPORT.md`](SECURITY_TEST_REPORT.md) for tested scenarios and production limitations. Passing tests are not a full penetration test and do not prove the app is vulnerability-free.
