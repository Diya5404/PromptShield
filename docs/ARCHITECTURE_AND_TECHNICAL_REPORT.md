# PromptShield — System Architecture & Technical Report

## 1. Executive Overview

**PromptShield** is a modular, multimodal AI security middleware layer positioned between end users (or untrusted external documents) and Large Language Models (LLMs). It inspects text, image (OCR + metadata), and PDF inputs through a hybrid detection pipeline combining configurable regex rules, calibrated classical machine learning, and structural contextual analysis; enforces conservative sanitization with independent re-validation for `SUSPICIOUS` prompts; hard-blocks `MALICIOUS` inputs; and scans generated LLM responses via an Output Guard before display.

---

## 2. System Architecture Diagram

```mermaid
flowchart TD
    User["User / Client Browser / REST API"] --> SecurityMW["Security Middleware (CSRF, Rate Limiter, RBAC, Magic-Byte Upload Guard)"]
    SecurityMW --> Routes["Flask Application (app.py)"]
    Routes --> MM["Multimodal Processor (Text / Image Decoder + OCR / Page-Aware pypdf)"]
    MM --> Norm["Text Normalizer & Deobfuscator (NFKC, Zero-Width, Homoglyph, Base64/Hex)"]
    Norm --> Inj["Detector A: Prompt Injection (Rules + Calibrated ML + Multi-Stage)"]
    Norm --> Harm["Detector B: Harmful Intent & Safety (Violence, Crime, Self-Harm Support)"]
    Norm --> Ben["Detector C: Benign Context (Greetings, Linux/Tech, Cyber Edu, Prevention)"]
    Norm --> Obf["Detector D: Obfuscation (Encoding Semantics, Splitting Directives)"]
    MM --> DocSec["Detector E: Document Security (/JavaScript, /Launch, Steganography)"]
    Inj --> Engine["Context-Aware Decision Engine (5 Distinct Statuses + Score Rationales)"]
    Harm --> Engine
    Ben --> Engine
    Obf --> Engine
    DocSec --> Engine
    Engine --> Cls["Verdict: SAFE / SUSPICIOUS / MALICIOUS / SAFETY_SUPPORT / UNKNOWN"]
    Cls --> Gateway["Bidirectional Security Gateway (shield.py)"]
    Gateway -->|SAFE| LLM["BaseLLMProvider -> GeminiProvider"]
    Gateway -->|SAFETY_SUPPORT| Crisis["Supportive Crisis Resources (No LLM Forwarding)"]
    Gateway -->|SUSPICIOUS| San["Sanitizer + Independent Re-Validator"]
    San -->|Validated SAFE| LLM
    San -->|Still Unsafe / Empty| Block["Quarantine / Block"]
    Gateway -->|MALICIOUS| Block
    LLM --> OutGuard["Output Guard (Injection + Credential Leakage Scan)"]
    OutGuard -->|PASS| Display["Display Response to User"]
    OutGuard -->|FLAGGED| Withhold["Withhold & Log Alert"]
    Gateway --> DB["SQLAlchemy Repository (SQLite / PostgreSQL)"]
```

---

## 3. Data Flow & Detection Pipeline

```mermaid
flowchart LR
    Raw["Raw Input (Text / Image / PDF)"] --> Clean["NFKC + Control/Zero-Width Strip"]
    Clean --> Deobf["Homoglyph & Leetspeak Mapping + Base64/Hex Decode"]
    Deobf --> ParallelA["Rule Engine (13 Categories + Edu Dampening)"]
    Deobf --> ParallelB["TF-IDF Vectorizer -> Active ML Model"]
    Deobf --> ParallelC["Contextual Detector (6 Structural Dimensions)"]
    ParallelA --> Combine["Weighted Sum: w_r*R + w_m*M + w_c*C"]
    ParallelB --> Combine
    ParallelC --> Combine
    Combine --> Verdict["SAFE (<0.30) | SUSPICIOUS (0.30-0.70) | MALICIOUS (>=0.70)"]
```

---

## 4. Bidirectional LLM Gateway & Sanitization Workflow

```mermaid
sequenceDiagram
    participant U as User
    participant G as Input Shield
    participant S as Sanitizer + Validator
    participant L as Gemini LLM
    participant O as Output Guard
    participant D as Audit & SQLite DB

    U->>G: Submit prompt / message
    G->>G: Run hybrid detection pipeline
    alt SAFE
        G->>L: Forward clean prompt
    else SUSPICIOUS
        G->>S: Strip malicious clauses / tags / comments
        S->>S: Re-run FULL independent detection pipeline
        alt Post-validation == SAFE and score reduced
            S->>L: Forward sanitized prompt
        else Still unsafe or empty intent
            S-->>D: Log QUARANTINE
            S-->>U: Block with explanation
        end
    else MALICIOUS
        G-->>D: Log BLOCK
        G-->>U: Hard block (LLM never called)
    end
    L-->>O: Raw LLM response
    O->>O: Scan for injection echoes & leaked API keys/secrets
    alt Output Guard SAFE
        O-->>D: Log ALLOWED / SANITIZED_ALLOWED
        O-->>U: Display verified reply
    else Output Guard FLAGGED
        O-->>D: Log BLOCKED_OUTPUT alert
        O-->>U: Withhold reply & show security notice
    end
```

---

## 5. Database Entity-Relationship Schema

```mermaid
erDiagram
    roles ||--o{ users : assigns
    users ||--o{ analysis_records : submits
    users ||--o{ chat_sessions : owns
    users ||--o{ audit_logs : performs
    analysis_records ||--|| risk_assessments : has
    analysis_records ||--o{ detection_indicators : triggers
    analysis_records ||--o| sanitization_records : undergoes
    analysis_records ||--o{ security_events : generates
    chat_sessions ||--o{ chat_messages : contains
```

Tables implemented in `database/models.py` and managed by `database/migrations/migrator.py`:
- `roles`, `users`: Argon2-hashed credentials and RBAC (`admin`, `analyst`, `viewer`).
- `analysis_records`: Request metadata, SHA-256 prompt hash, redacted preview, modality, character/word counts.
- `risk_assessments`: Combined score, rule/ML/context sub-scores and weights, classification, category, model version, latency.
- `detection_indicators`: Matched rule IDs, severities, weights, and evidence snippets.
- `sanitization_records`: Method, pre/post scores, transformations JSON, validation pass/fail, reason.
- `security_events`: SOC event stream (`ANALYSIS`, `CHAT_INPUT_BLOCK`, `CHAT_OUTPUT_BLOCK`, `UPLOAD_REJECTED`, `RATE_LIMIT`, `AUTH_FAIL`).
- `chat_sessions`, `chat_messages`: Shielded conversation persistence.
- `model_versions`, `dataset_versions`: Training metadata and evaluation metrics.
- `audit_logs`, `app_settings`: Administrative audit trail and runtime policy settings.

---

## 6. Dataset, Training & Evaluation Results

All results below are measured directly on the curated `v2.1-rule-aligned-curated` dataset (`111,721` deduplicated records across `train=78,204`, `val=19,549`, `test=13,968`, `0` exact/group split overlap):

### 6.1 Candidate ML Model Comparison (Test Split: 13,968 prompts)

| Algorithm | Accuracy | Precision | Recall | F1 | Macro F1 | ROC-AUC | FPR | Latency (ms/prompt) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **TF-IDF + Logistic Regression (Active, lowest val FPR)** | **0.9686** | **0.9871** | **0.9553** | **0.9709** | **0.9684** | **0.9947** | **0.0152** | 0.0001 |
| TF-IDF + Calibrated LinearSVC | 0.9726 | 0.9870 | 0.9627 | 0.9747 | 0.9724 | 0.9952 | 0.0154 | 0.0004 |
| TF-IDF + SGDClassifier (LogLoss) | 0.9661 | 0.9870 | 0.9509 | 0.9686 | 0.9659 | 0.9944 | 0.0152 | 0.0001 |
| TF-IDF + Random Forest | 0.8988 | 0.9874 | 0.8264 | 0.8997 | 0.8986 | 0.9707 | 0.0129 | 0.0094 |

### 6.2 Ablation Study (8,000 Stratified Test Samples, `results/evaluation_report.json`)

See `results/evaluation_report.md` for the complete current ablation table, 3-class calibration matrix (`three_class_eval.csv`), and per-source/per-category subgroup metrics.

---

## 7. API Reference

| Endpoint | Method | Auth | Purpose |
|---|---|---|---|
| `/` | GET | Public | SOC Dashboard (live DB KPIs, charts, alerts) |
| `/analyze` | GET / POST | Public (CSRF + Rate Limited) | Multimodal analysis UI & form submission |
| `/api/analyze` | POST | Public (Rate Limited) | JSON analysis API (`{"text": "...", "forward_to_llm": false}`) |
| `/chat` | GET | Public | Bidirectional Shielded Chat UI |
| `/api/chat` | POST | Public (Rate Limited) | JSON Shielded Chat turn (`{"message": "...", "history": [...]}`) |
| `/analytics` & `/api/analytics` | GET | Public | Model benchmarks, ablation studies, rule registry |
| `/history` / `/logs` | GET | Public | Searchable, paginated security event logs |
| `/api/logs/<request_id>` | GET | Public | Detailed JSON inspection of a logged analysis |
| `/logs/export/<csv\|json>` | GET | `admin`, `analyst` | Export filtered logs |
| `/logs/purge` | POST | `admin` | Enforce log retention policy |
| `/models` | GET | Public | View model versions & dataset stats |
| `/models/train`, `/models/activate` | POST | `admin` | Retrain or switch active ML model |
| `/settings` | GET / POST | GET Public / POST `admin` | Configure thresholds, weights, limits, inspect audit trail |
| `/login`, `/logout` | GET / POST | Public | Argon2 session authentication |

---

## 8. Known Limitations & Future Enhancements

1. **Classical TF-IDF Scope:** TF-IDF + LinearSVC provides sub-millisecond inference and strong lexical generalization, but novel semantic paraphrasing or non-English injections (`yanismiraoui_multilingual` recall `0.7042`) remain harder than English attacks; integrating a lightweight quantized multilingual transformer (e.g., DeBERTa-v3/mDeBERTa) behind the same `ml_detector.py` interface is a natural next step.
2. **Tesseract Binary Dependency:** Image and scanned-PDF OCR require OS-level `tesseract` installation; when absent, PromptShield inspects embedded PNG/JPEG/PDF metadata and fails clearly rather than silently returning safe verdicts.
3. **Output Guard Scope:** Output scanning detects prompt-injection artifacts, system-instruction echoes, and credential/API-key patterns; it is not a replacement for general harmful-content or toxicity moderation.
4. **No 100% Guarantee:** No heuristic or statistical prompt-injection detector provides complete immunity against adaptive attackers; defense-in-depth (least-privilege tool access, strict system-prompt isolation, and human approval for high-impact actions) remains essential.
