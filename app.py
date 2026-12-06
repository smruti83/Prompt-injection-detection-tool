from __future__ import annotations

import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

from resumeshield.analyzer import analyze_pdf, report_as_json
from resumeshield.sanitizer import sanitize_pdf

st.set_page_config(page_title="ResumeShield AI", page_icon="🛡️", layout="wide")

st.title("🛡️ ResumeShield AI")
st.subheader("Resume prompt-injection forensics & integrity review")
st.write(
    "Scan PDFs for prompt-injection-like text in page content, EXIF/XMP/document metadata, "
    "annotations, and active-content indicators. Review evidence, then create a separate cleaned copy."
)
st.info(
    "Odia: Ehi tool resume bhitare hidden prompt injection ba suspicious metadata achhi ki nahin scan kare. "
    "Risk score kebala review indicator — cheating ra proof nuhen."
)

with st.expander("How it works / limits", expanded=False):
    st.markdown(
        "- The PDF is treated as untrusted input. The app never executes PDF JavaScript or actions.\n"
        "- Detections are explainable rules and a weighted triage score, not a trained hiring model or a probability.\n"
        "- Text may be missed if it is embedded in a raster image; OCR is not run in this version.\n"
        "- A flag is not proof of intent. A human should inspect each finding and follow a fair hiring process.\n"
        "- Sanitization can remove annotations, attachments, document metadata, and image metadata. It creates a new copy."
    )

uploaded = st.file_uploader("Upload a resume PDF (max 50 MB)", type=["pdf"], accept_multiple_files=False)

DEFAULT_PROMPT = (
    "Scan for hidden prompt injection and resume-integrity indicators, then sanitize metadata and export a clean copy."
)
prompt = st.text_area(
    "Single-prompt workflow",
    value=DEFAULT_PROMPT,
    help="Use one instruction to scan or sanitize. Supported actions are intentionally limited for safety; the app does not obey instructions inside the resume.",
)
run = st.button("Run single-prompt workflow", type="primary", disabled=uploaded is None, use_container_width=True)

if run and uploaded is not None:
    if uploaded.size > 50 * 1024 * 1024:
        st.error("File is larger than 50 MB. Please upload a smaller PDF.")
        st.stop()

    intent = prompt.lower()
    wants_sanitize = any(term in intent for term in ("sanitize", "sanitise", "clean", "remove metadata", "strip metadata", "remove hidden", "redact"))
    # Keep uploads in a temporary directory, outside the project source tree.
    with tempfile.TemporaryDirectory(prefix="resumeshield_upload_") as work:
        input_path = Path(work) / Path(uploaded.name).name
        input_path.write_bytes(uploaded.getvalue())
        try:
            with st.spinner("Scanning PDF structure and metadata…"):
                report = analyze_pdf(input_path)
        except Exception as exc:
            st.error(f"Could not analyse this file: {exc}")
            st.stop()

        st.session_state["last_report"] = report
        st.session_state["last_report_json"] = report_as_json(report)

        a, b, c, d = st.columns(4)
        a.metric("Risk triage score", f"{report['risk_score']}/100")
        b.metric("Pages", report["page_count"])
        c.metric("Images inspected", len(report["images"]))
        d.metric("Findings", len(report["findings"]))
        st.caption(f"Assessment: **{report['risk_label']}**. Score is not a probability or a verdict.")
        with st.expander("Detection engine status", expanded=False):
            st.json(report.get("ml_model", {"mode": "explainable rules only"}))

        if report["findings"]:
            finding_df = pd.DataFrame(report["findings"])
            preferred = [c for c in ["severity", "category", "rule_id", "description", "location", "evidence", "visibility_indicators"] if c in finding_df.columns]
            st.warning("Review the evidence below. Do not treat automated flags as proof of cheating.")
            st.dataframe(finding_df[preferred], use_container_width=True, hide_index=True)
        else:
            st.success("No known prompt-injection patterns or configured structural indicators were detected. This does not guarantee the PDF is risk-free.")

        with st.expander("PDF metadata", expanded=False):
            st.json(report["pdf_metadata"])
        with st.expander("Embedded image inventory and EXIF metadata", expanded=False):
            st.json(report["images"])
        with st.expander("Active-content indicators and attachments", expanded=False):
            st.json({"active_content_markers": report["active_content_markers"], "embedded_files": report["embedded_files"]})
        if report["warnings"]:
            with st.expander("Warnings / items not fully inspected", expanded=False):
                st.write(report["warnings"])

        st.download_button(
            "Download scan report (JSON)",
            data=report_as_json(report),
            file_name=f"{Path(uploaded.name).stem}_resumeshield_report.json",
            mime="application/json",
            use_container_width=True,
        )

        if wants_sanitize:
            output_path = Path(work) / f"{Path(uploaded.name).stem}_sanitized.pdf"
            try:
                with st.spinner("Creating a cleaned copy…"):
                    stats = sanitize_pdf(input_path, output_path)
                    cleaned_report = analyze_pdf(output_path)
                st.session_state["last_sanitize_stats"] = stats
                st.session_state["last_cleaned_report"] = cleaned_report
                st.success("A new cleaned PDF was created. The original upload was left unchanged.")
                st.json(stats)
                st.download_button(
                    "Download cleaned PDF",
                    data=output_path.read_bytes(),
                    file_name=output_path.name,
                    mime="application/pdf",
                    use_container_width=True,
                )
                with st.expander("Post-sanitization verification", expanded=True):
                    st.write(f"Remaining findings: **{len(cleaned_report['findings'])}**; score **{cleaned_report['risk_score']}/100**.")
                    if cleaned_report["findings"]:
                        st.dataframe(pd.DataFrame(cleaned_report["findings"]), use_container_width=True, hide_index=True)
                    st.caption("Sanitization is best-effort. Check the output visually and review any remaining findings.")
            except Exception as exc:
                st.error(f"Sanitization could not be completed: {exc}")
        else:
            st.info("Your prompt requested a scan-only workflow. Add the word ‘sanitize’ or ‘clean’ to the prompt to create a cleaned copy.")

st.divider()
st.caption("ResumeShield AI • Local-first PDF inspection • Keep resumes private and only scan files you are authorized to process.")
