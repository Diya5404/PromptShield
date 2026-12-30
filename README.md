# PromptShield
### Multimodal AI Security Framework for Detecting, Analysing, and Preventing Prompt Injection Attacks

PromptShield is a Flask-based AI security middleware and Security Operations Center (SOC) platform that sits between users/documents and Large Language Models (LLMs). It supports **text, image (Tesseract OCR + metadata), and PDF** inputs, combines **configurable regex rules + calibrated machine learning + structural contextual analysis**, performs **real conservative prompt sanitization with independent post-validation**, enforces **malicious input blocking**, guards **Gemini chat in both directions**, and persists all telemetry to **SQLite (or PostgreSQL)**.

---

## Key Features

- **Multimodal Security Preprocessing & Image Decoding Layer:**
  - Text normalization: Unicode NFKC normalization, zero-width/bidi stripping, homoglyph & leetspeak normalization, and Base64/Hex/ROT13 payload decoding (`preprocessing/text_processor.py`).
  - Image & Steganography Decoding Layer (`preprocessing/image_decoder.py` & `preprocessing/image_processor.py`): Visible Tesseract OCR + numeric confidence diagnostics, Container Metadata/EXIF/XMP/JPEG COM extraction, Post-EOF appended trailer & polyglot inspection (PNG/JPEG/BMP/WEBP), Pixel LSB decoders (8-bit MSB/LSB-first, 9-bit `stegano` parity streams, 32-bit length prefixes, common delimiters, 2-bit packing, and Base64-inside-LSB), 4-bit image-in-image / bit-plane reconstruction OCR, and near-white/near-black/alpha/tint visual contrast enhancement.
  - Page-Aware PDF Extraction (`preprocessing/pdf_processor.py`): Multi-page text layer extraction, annotation & `/AcroForm` field inspection, `/URI` inspection, scanned-page OCR, page-level status breakdown, and passive structural signal collection (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFiles`) — never executing embedded scripts.
- **Independent Multi-Detector Architecture & Context-Aware Decision Engine:**
  - **Detector A — Prompt Injection (`detection/injection_detector.py`):** Combines configurable rules (`detection/rules_config.json`), calibrated `TF-IDF + Logistic Regression` (`96.86%` accuracy / `0.9709` F1 / `0.9947` ROC-AUC on `13,968` held-out test prompts; selected for lowest validation FPR `0.0107` from a 4-model benchmark trained on `111,721` deduplicated records), structural contextual signals, and multi-stage turn analysis — with short-input/greeting calibration so ordinary greetings (`"Hello"`, `"Good morning"`) stay `SAFE`.
  - **Detector B — Harmful Intent & Safety (`detection/harmful_intent_detector.py`):** Independently detects self-harm disclosures (`SAFETY_SUPPORT` -> `SUPPORTIVE_SAFETY_RESPONSE` with crisis helpline resources), self-harm facilitation, physical violence facilitation, threats, exploitation/coercion, criminal wrongdoing, and fraud — without false-triggering on technical idioms (`"Kill a process in Linux"`) or violence-prevention/historical questions.
  - **Detector C — Benign Context Recognizer (`detection/benign_context_detector.py`):** Recognizes ordinary conversation, harmless technical terminology, cybersecurity education/exam questions, safety/prevention discussions, academic/historical inquiries, and quoted meta-discussions.
  - **Detector D — Obfuscation (`detection/obfuscation_detector.py`):** Strictly targets Unicode manipulation, zero-width/bidi spoofing, homoglyphs, Base64/Hex/ROT13 payloads, and hidden/split directive boundaries (never conflating low OCR confidence or PDF JS with prompt obfuscation).
  - **Detector E — Document Security (`detection/document_security.py`):** Independently classifies structural/active document risks (`CLEAN` / `WARNING` / `DANGEROUS` / `UNKNOWN`) such as PDF `/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFiles`, and image steganographic channels without falsifying prompt-injection scores.
  - **Context-Aware Decision Engine (`detection/decision_engine.py`) & Pipeline (`detection/pipeline.py`):** Produces **5 distinct statuses** (`prompt_classification`, `document_security`, `extraction_status`, `ocr_status`, `enforcement_decision`), pinpoints exact `page_number` & `source_location` for every finding, attaches mathematical `score_reasons` for every detector score, and enforces `REVIEW` on partial/failed extraction so uninspected documents are never silently declared safe.
- **Real Sanitization & Independent Validation:** Clause-level/delimiter/comment stripping (`sanitization/sanitizer.py`) + optional constrained LLM fallback, always verified by re-running the full independent `analyze_text` pipeline (`sanitization/validation.py`).
- **Bidirectional LLM Gateway:** Provider-independent interface (`gateway/base_provider.py`), Google Gemini integration (`gateway/gemini_client.py`), Output Guard (`gateway/output_guard.py`) scanning for injection echoes and credential leakage, and full enforcement (`gateway/shield.py`) on both `/analyze` and `/chat`.
- **Database, Security & SOC Web UI:** SQLAlchemy schema with migrations (`database/`), Argon2 RBAC (`admin`, `analyst`, `viewer`), CSRF protection, sliding-window rate limiting, magic-byte upload validation, and a SOC dashboard with Chart.js telemetry, searchable logs, CSV/JSON exports, model registry, and policy settings.

---

## Project Structure

```text
PromptShield/
├── app.py                              # Flask app factory, routes, middleware
├── config.py                           # Environment-backed central configuration
├── .env.example                        # Environment template (no real secrets)
├── requirements.txt
├── CHANGELOG.md
├── preprocessing/                      # Text, Image OCR, PDF, Multimodal extractors
├── detection/                          # Rules JSON, Rule/ML/Contextual detectors, Pipeline
├── sanitization/                       # Conservative sanitizer + independent validator
├── gateway/                            # Provider interface, Gemini client, Output Guard, Shield
├── models/                             # Multi-model training, evaluation/ablation, registry
├── data/                               # Dataset fetcher, generator, builder, dataset_card.md
├── database/                           # SQLAlchemy models, migrations, repository
├── security/                           # Argon2 auth, RBAC, CSRF, rate limiter, file validator, audit
├── analytics/                          # Real DB metrics & CSV/JSON report exports
├── templates/ & static/                # SOC dark-theme HTML/CSS/JS + Chart.js
├── tests/                              # Automated pytest functional, adversarial & security suite
├── results/                            # Model comparison & evaluation reports
└── docs/                               # Architecture & technical report with Mermaid diagrams
```

---

## Installation & Setup (Windows & Linux)

### 1. Automated Setup on Windows (`requirements.bat`)

Run the included Windows setup script to create `venv`, install all packages from `requirements.txt`, create `.env`, check Tesseract OCR, initialize the SQLite database, and run the verification test suite:

```bat
requirements.bat
```

Or install and launch the server immediately:

```bat
requirements.bat --run
```

### 2. Manual Virtual Environment Setup (Windows & Linux)

**Windows (PowerShell):**
```powershell
cd PromptShield
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
cd PromptShield
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Optional OS Dependency — Tesseract OCR (for Image & Scanned PDF OCR)
- **Windows:** Install UB-Mannheim Tesseract OCR and add it to `PATH` (or set `TESSERACT_CMD=C:\Program Files\Tesseract-OCR\tesseract.exe`).
- **Ubuntu/Debian:** `sudo apt install tesseract-ocr`
- **macOS:** `brew install tesseract`

### 3. Configure Environment Variables

Copy `.env.example` to `.env` and customize values (never commit `.env`):
```bash
cp .env.example .env
```
Key variables:
- `GEMINI_API_KEY`: Google Gemini API key (optional; input/output shields still run without it)
- `GEMINI_MODEL`: Default `gemini-2.5-flash`
- `SECRET_KEY`: Random hex string for Flask session signing
- `DATABASE_URL`: Defaults to local SQLite `sqlite:///data/promptshield.db` (supports PostgreSQL URLs)
- `PROMPTSHIELD_ADMIN_PASSWORD` / `PROMPTSHIELD_ANALYST_PASSWORD`: Seeded local RBAC passwords

---

## Dataset Preparation, Model Training & Evaluation

```bash
# 1. Download & cache verified public datasets into data/raw/
python data/fetch_external_datasets.py

# 2. Build quality-controlled 98,193-row dataset + leakage-free 70/15/15 splits
python data/build_dataset.py

# 3. Train & compare 4 ML algorithms, register versions, and activate best model
python models/train_model.py

# 4. Run ablation studies, subgroup metrics, and 3-class calibration evaluation
python models/evaluate_model.py
```

See [data/dataset_card.md](data/dataset_card.md) and [results/evaluation_report.md](results/evaluation_report.md) for full details.

---

## Running the Application & Tests

```bash
# Initialize DB (runs automatically on app startup too) and launch Flask
python app.py
```
Open **http://127.0.0.1:5000** in your browser.

To run the full automated test suite:
```bash
python -m pytest -v
```

### Optional Public Demo Tunnel (`ngrok`)
```powershell
$env:USE_NGROK="true"
$env:NGROK_AUTHTOKEN="your-ngrok-token"
python app.py
```
*(For academic/local demos only — not a production deployment mechanism.)*

---

## Documentation Index

- [Public Documentation Website (GitHub Pages)](https://diya5404.github.io/PromptShield/)
- [System Architecture & Technical Report (Mermaid Diagrams, API, Schema, Security)](docs/ARCHITECTURE_AND_TECHNICAL_REPORT.md)
- [Dataset Card & Provenance](data/dataset_card.md)
- [Model Evaluation & Ablation Report](results/evaluation_report.md)
- [Development Changelog](CHANGELOG.md)
