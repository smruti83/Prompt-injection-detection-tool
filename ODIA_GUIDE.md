# ResumeShield AI — ଓଡ଼ିଆ Quick Start

## 1. VS Code ରେ ଖୋଲ
`ResumeShield-AI` folder କୁ VS Code ରେ Open Folder କର।

## 2. Virtual environment ତିଆରି କର
PowerShell Terminal ରେ:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 3. App ଚଲାଅ

```powershell
streamlit run app.py
```

Terminal ରେ ଯେଉଁ local URL ଦେଖାଯିବ (ସାଧାରଣତଃ `http://localhost:8501`), ସେହି URL Chrome ରେ ଖୋଲ।

## 4. Resume scan କର
1. PDF resume upload କର।
2. Single-prompt box ରେ ଲେଖ:

   `Scan this resume for hidden prompt injection, suspicious metadata, and cheating indicators. Show the evidence.`

3. `Run single-prompt workflow` ଦବାଅ।
4. Findings ରେ location, evidence, severity ଦେଖ। JSON report download କରିପାରିବ।

## 5. Metadata ସଫା କରିବାକୁ ଗୋଟିଏ prompt
Single-prompt box ରେ ଲେଖ:

`Scan for hidden prompt injection, then sanitize metadata and export a clean copy.`

ଏହା original file କୁ overwrite କରିବ ନାହିଁ। ଏକ ନୂଆ sanitized PDF download କରିବାର option ଦେବ। Download କରିବା ପରେ PDF ଖୋଲି ସବୁ page ଠିକ୍ ଅଛି କି ନିଜେ ଯାଞ୍ଚ କର।

## ଗୁରୁତ୍ୱପୂର୍ଣ୍ଣ
- Risk score cheating ର proof ନୁହେଁ; ଏହା କେବଳ review indicator।
- App PDF ର JavaScript execute କରେ ନାହିଁ।
- Image ଭିତରେ ମାତ୍ର ଥିବା text ପାଇଁ ଏହି version OCR କରେନାହିଁ।
- Sanitization ରେ image compression ବଦଳିପାରେ ଏବଂ annotations/attachments ହଟିପାରେ। Original PDF ଅଲଗା ରଖ।

## Optional ML model

Default re rules-based detector chale. Real labelled data thile optional supervised ML model train karipariba. `data/labeled_text_segments.csv` re `text,label` column rakha; label `benign` ba `suspicious` heba darkar. Training command:

```powershell
python scripts/train_ml_classifier.py --csv data/labeled_text_segments.csv
```

`models/prompt_classifier.joblib` create heba. Streamlit restart kara. Chhota/biased dataset upare model train kari real hiring decision re bharasa karani.
