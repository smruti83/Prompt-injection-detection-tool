# ResumeShield AI — Security Test Report

**Test date:** 2026-10-27  
**Scope:** Local code review, unit/regression tests, and generated synthetic PDFs.  
**Result:** 12 automated tests passed; Python compilation check passed.

## Automated checks performed

| Test | Result | Notes |
|---|---|---|
| Prompt-injection phrase in JPEG EXIF metadata | PASS | The scanner finds the phrase in an embedded image on page 2; sanitization removes it from the cleaned output. |
| Small/near-white hidden prompt-like page text | PASS | The scanner flags it as potentially hidden; sanitization redacts the tested span. |
| PDF `/OpenAction` and `/JavaScript` indicators | PASS | The scanner reports markers from the PDF object structure without executing the action; sanitization nulls the tested catalog `OpenAction`. |
| Ordinary resume text | PASS | The basic benign test has no prompt-injection findings. |
| Empty PDF | PASS | Rejected before scanning/sanitizing. |
| Invalid non-PDF input | PASS | The analyzer rejects the tested invalid input. |
| Upload greater than 50 MiB | PASS | Analyzer and sanitizer reject it before PDF parsing; Streamlit upload size is capped at 50 MiB in `.streamlit/config.toml`. |
| Password-protected PDF | PASS | Analyzer and sanitizer reject the tested locked file with an explanatory error. |
| Excessive page count | PASS | Analyzer and sanitizer reject documents above 500 pages. |
| Excessively large embedded image | GUARD IMPLEMENTED | Metadata inspection and image re-encoding check dimensions before pixel decoding; this limit was code-reviewed but not separately exercised with a 60-megapixel-plus fixture. Sanitization notes that such an image may retain metadata. |
| Output path equals original path | PASS | Sanitizer refuses to overwrite the original, and the original bytes remain unchanged. |
| Multi-page image sanitization | PASS | A metadata-bearing image used only on page 2 is re-encoded and the relevant prompt text no longer appears in the re-scan. |
| Source compilation | PASS | `python -m compileall -q app.py resumeshield scripts tests` completed. |

### Test command

Run from the project root:

```powershell
python -m pytest -q
```

Expected current result:

```text
12 passed
```

## Runtime/UI smoke test

The Streamlit web UI was not started in this execution environment because the `streamlit` command/package was not installed here. The project declares Streamlit in `requirements.txt`; install the requirements and run the documented command to verify the UI in the target environment.

## Source-level checks

A targeted source scan looked for obvious use of `eval`, `exec`, shell/subprocess calls, HTTP clients, sockets, and direct pickle deserialization. No matching calls were found in the project Python files during this check. This is a narrow heuristic, not proof that code is vulnerability-free.

The app's workflow prompt is a limited keyword-based command selector; it does not send resume content to an LLM or treat instructions found in the resume as app commands. PDF action markers are inspected as inert object text; the application code does not invoke them.

## Important limitations / remaining risks

- **This is not a full penetration test or an independent security audit.** Tests used generated fixtures; they did not scan the user's actual resume PDF.
- Pattern matching can miss obfuscated/novel prompt injections and can flag innocent text. Findings are not proof of cheating or intent.
- This version does not OCR text embedded only as pixels. Scan output must not be treated as a definitive clean bill of health.
- PDF parsing and image decoding process untrusted files. For internet-facing production, process them in an isolated worker with CPU, memory, page-count, and time limits, keep parser dependencies patched, and consider malware scanning.
- Add authentication/authorization, rate limits and quotas, TLS, privacy notice/consent, retention/deletion controls, encrypted temporary storage, and privacy-preserving audit logs before public deployment.
- No dependency CVE audit was performed in this run. Use a dependency scanner such as `pip-audit` in CI and review/patch findings before production deployment.
- Sanitization is best-effort. It can remove annotations, attachments, automatic actions, and image metadata, or change image compression. Always inspect the cleaned PDF visually and preserve the original.
- Automated scoring must not be used to make an automatic hiring rejection decision. Have a human review the evidence under a fair and consistent process.

## Conclusion

The current regression suite passes for the specific scenarios listed above. This provides evidence that those paths behave as expected; it does **not** establish that the application is production-secure or detects every possible injection.
