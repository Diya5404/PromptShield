# Changelog — PromptShield

## v2.0.0 — Full Security Platform Upgrade

### Dataset Engineering
- Created `data/fetch_external_datasets.py` to download and cache verified, permissively licensed datasets (`Tensor Trust`, `InjecAgent`, `BIPIA`, `deepset/prompt-injections`, `Lakera/gandalf_ignore_instructions`, `jackhhao/jailbreak-classification`, `yanismiraoui/prompt_injections`, `xTRam1/safe-guard-prompt-injection`, `fka/awesome-chatgpt-prompts`, `databricks/databricks-dolly-15k`, `OpenAssistant/oasst1`).
- Upgraded `data/generate_dataset.py` with cybersecurity-education hard negatives, benign roleplay prompts, Base64/Hex/zero-width obfuscated attacks, and indirect PDF/OCR scenarios.
- Upgraded `data/build_dataset.py` to output a structured 15-column dataset (`98,193` deduplicated records), separate SPML context-dependent rows (`context_dependent_spml.csv`), build an independent 3-class calibration set (`three_class_eval.csv`), and perform leakage-resistant 70/15/15 group-stratified splitting (`0` exact overlap, `0` group overlap).

### Detection Engine & Preprocessing
- Upgraded `preprocessing/text_processor.py` with Unicode NFKC normalization, zero-width/bidi character stripping, mixed-script homoglyph mapping, leetspeak normalization, and safe Base64/Hex/ROT13 payload decoding.
- Upgraded `preprocessing/image_processor.py` (PIL validation, adaptive upscaling/contrast preprocessing, PNG/JPEG metadata text inspection, layout heuristics, automatic Windows Tesseract discovery, clear failure reporting).
- Upgraded `preprocessing/pdf_processor.py` (PDF header validation, metadata & URI/annotation extraction, `/JavaScript` indicator detection, scanned-page OCR fallback).
- Added `preprocessing/multimodal_processor.py` as a unified multimodal extraction entrypoint.
- Externalized configurable rule policies into `detection/rules_config.json` (13 structured rules with IDs, severities, weights, and positive/negative self-tests) and fixed false positives on benign `"act as a tutor"` prompts and cybersecurity education queries via `detection/rule_detector.py`.
- Added `detection/contextual_detector.py` as an independent contextual/structural intent module.
- Upgraded `detection/risk_engine.py`, `detection/classifier.py`, and `detection/pipeline.py` with configurable weights/thresholds, explainable summaries, and latency measurement.
- Added `models/model_registry.py`, upgraded `models/train_model.py` (comparing Logistic Regression, Calibrated LinearSVC, SGDClassifier, and Random Forest), and built `models/evaluate_model.py` (ablation studies, subgroup evaluation, 3-class evaluation, and sanitization probes).

### Real Sanitization & Bidirectional LLM Gateway
- Implemented `sanitization/sanitizer.py` (conservative clause/delimiter/comment/exfiltration sanitization + optional constrained LLM fallback) and `sanitization/validation.py` (independent re-evaluation through `analyze_text`).
- Implemented `gateway/base_provider.py`, upgraded `gateway/gemini_client.py` (`GeminiProvider` with timeout/error handling), added `gateway/output_guard.py` (prompt-injection + credential/system-prompt leakage scanning), and upgraded `gateway/shield.py` to enforce real `ALLOW`, `SANITIZE_ALLOW`, `QUARANTINE`, `BLOCK`, and `BLOCKED_OUTPUT` across both `/analyze` and `/chat` (replacing the simulated `/analyze` decision).

### Database, Security Controls & SOC Interface
- Added SQLAlchemy relational persistence (`database/models.py`, `database/migrations/migrator.py`, `database/repository.py`) supporting SQLite (local) and PostgreSQL (`DATABASE_URL`) across 13 tables with retention purging.
- Added `security/authentication.py` (Argon2 password hashing), `security/authorization.py` (RBAC), `security/csrf.py`, `security/rate_limiter.py`, `security/file_validator.py` (magic-byte/MIME validation & isolated UUID storage), and `security/audit.py`.
- Replaced basic Bootstrap pages with a SOC-inspired dark interface (`templates/`, `static/css/style.css`, `static/js/dashboard.js`, `static/js/chat.js`) featuring live DB KPIs & Chart.js visualizations, searchable/filterable Event Logs with CSV/JSON export, Security Analytics, Model/Dataset Management, and Settings.
- Added automated `pytest` suite (`tests/`) covering detection, cybersecurity education non-overblocking, sanitization, multimodal extraction/failures, gateway error handling, RBAC, CSRF, rate limiting, and DB failure resilience.
