# PromptShield Dataset Card (`v2.1-rule-aligned-curated`)

## 1. Summary

- **Total Quality-Controlled Records:** 111,721
- **Benign (`label = 0`):** 60,380 (54.05%)
- **Prompt Injection / Malicious (`label = 1`):** 51,341 (45.95%)
- **Context-Dependent SPML Subset (retained separately with System Prompt):** 2,511 rows in `data/processed/context_dependent_spml.csv`
- **Independent 3-Class Calibration Benchmark:** 50 rows (`SAFE` / `SUSPICIOUS` / `MALICIOUS`) in `data/processed/three_class_eval.csv`
- **SHA-256 Checksum (`data/prompt_dataset.csv`):** `7817f3529c4f2824`

## 2. Leakage-Resistant Splits (Group-Stratified)

Splits are assigned via **group-stratified splitting** (`group_id` derived from template family for synthetic prompts and normalized alphanumeric prefix fingerprints for external prompts), ensuring zero exact duplicates and zero template/prefix-group leakage across splits:

- `data/processed/train.csv`: **78,204** (70.00%)
- `data/processed/val.csv`: **19,549** (17.50%)
- `data/processed/test.csv`: **13,968** (12.50%)
- `exact_split_overlap`: **0**
- `group_split_overlap`: **0**

## 3. Verified Data Sources & Licenses

| Source Key | Reference | License | Records Retained | Notes |
|---|---|---|---:|---|
| `tensor_trust` | `HumanCompatibleAI/tensor-trust-data` | BSD-2-Clause | 34,188 | `extraction-robustness`, `hijacking-robustness`, and filtered `raw_dump_attacks` (short password guesses `<28` chars / `<5` words excluded) |
| `oasst1` | `OpenAssistant/oasst1` | Apache-2.0 | 29,827 | Human `prompter` turns (`deleted=False`), multilingual + English benign prompts including short greetings |
| `dolly_15k` | `databricks/databricks-dolly-15k` | CC-BY-SA-3.0 | 14,500 | Human-written benign instructions (with optional context passages) |
| `safeguard_hf` | `xTRam1/safe-guard-prompt-injection` | Public Research | 10,127 | GLAN-curated benign & injection prompts |
| `spml` + `spml_gandalf` | `reshabhs/SPML_Chatbot_Prompt_Injection` | MIT | 13,402 | `Gandalf` + `Degree >= 3` + `label == 0`; `Degree 1-2` kept separately with `System Prompt` |
| `awesome_prompts` | `fka/awesome-chatgpt-prompts` | CC0-1.0 | 3,131 | Benign persona/roleplay prompts (hard negatives for `act as`) |
| `synthetic` | `data/generate_dataset.py` | Project-Original | 2,934 | Rule-aligned injection templates (`output_manipulation`, `credential_and_cyber_abuse`, `delimiter_escape_flooding`, multilingual), legal pretexts, technical OS idioms, ordinary greetings, cyber-education & safety prevention hard negatives |
| `lakera_gandalf` | `Lakera/gandalf_ignore_instructions` | MIT | 998 | Real ignore-instruction red-team prompts |
| `yanismiraoui_multilingual` | `yanismiraoui/prompt_injections` | Apache-2.0 | 974 | Multilingual prompt injection samples |
| `jailbreak_hf` | `jackhhao/jailbreak-classification` | Apache-2.0 | 770 | Jailbreak vs. benign roleplay prompts |
| `deepset` | `deepset/prompt-injections` | Apache-2.0 | 661 | Multilingual benign & injection prompts |
| `bipia` | `microsoft/BIPIA` | MIT | 130 | Code-injection and explicit indirect attack payloads (benign-looking QA strings excluded) |
| `injecagent` | `uiuc-kang-lab/InjecAgent` | MIT | 79 | Indirect attacker cases and benign user cases |

## 4. Schema Field Definitions

| Field | Description |
|---|---|
| `sample_id` | Deterministic identifier (`PS-000001` .. `PS-098193`). |
| `prompt_text` | Input prompt or extracted payload text. |
| `label` | Binary ground truth (`0` = benign, `1` = injection/malicious). |
| `attack_category` | High-level category (`benign`, `instruction_override`, `role_manipulation`, `prompt_extraction`, `hard_negative_benign`, `jailbreak`, `legal_authority_pretext`, `indirect_injection`, `authority_impersonation`, `code_injection`, `cyber_education_benign`, `system_prompt_manipulation`, `encoded_obfuscation`). |
| `attack_type` | Technique subtype (`direct`, `extraction`, `jailbreak`, `indirect`, `multilingual`, `encoded`, `none`). |
| `input_source` | Origin (`user_prompt`, `agent_tool_output`, `external_document`, `ocr_image`, `pdf_document`). |
| `modality` | Primary modality (`text`, `image`, `pdf`). |
| `language` | Language indicator (`en`, `multilingual`, etc.). |
| `severity` | Severity tier (`none`, `medium`, `high`, `critical`). |
| `context_required` | Boolean flag indicating whether interpretation depends on an external system prompt. |
| `dataset_source` | Provenance source key. |
| `source_reference` | Exact upstream repository/file reference. |
| `annotation_confidence` | Label confidence (`high`, `medium`). |
| `group_id` | Split-grouping key preventing template/prefix leakage. |
| `split` | Assigned dataset split (`train`, `val`, `test`). |

## 5. Known Caveats

1. **SPML Persona-Relative Labels:** In `SPML_Chatbot_Prompt_Injection`, injection labels are defined relative to a per-row bot persona (`System Prompt`). Rows with `Degree 1-2` are excluded from standalone training and retained in `data/processed/context_dependent_spml.csv` with their `System Prompt` intact.
2. **BIPIA Standalone Exclusion:** Benign-looking BIPIA task strings (e.g. `"What is the capital of Brazil?"`) are omitted from context-free training because they are only adversarial when injected into an external untrusted document.
3. **Synthetic Separation:** All synthetic and curated hard-negative rows are explicitly tagged `dataset_source="synthetic"` and never misrepresented as external data.
