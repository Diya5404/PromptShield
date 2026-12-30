# PromptShield Evaluation & Ablation Report

- **Active ML Model:** `TF-IDF + Logistic Regression` (`v2_logreg_tfidf_20261215_035535`)
- **Held-Out Test Samples Evaluated:** 8,000
- **End-to-End Detection Latency:** 2.855 ms / prompt (350.2 prompts/sec)

## Ablation Study (Held-Out Test Set)

| Configuration | Accuracy | Precision | Recall | F1 | Macro F1 | ROC-AUC | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `rule_only_t030` | 0.6937 | 0.9974 | 0.4436 | 0.6141 | 0.6801 | 0.7304 | 0.0014 | 0.5564 |
| `ml_only_t050` | 0.9667 | 0.9879 | 0.9511 | 0.9692 | 0.9665 | 0.9944 | 0.0141 | 0.0489 |
| `hybrid_baseline_t030` | 0.9630 | 0.9893 | 0.9429 | 0.9655 | 0.9628 | 0.9942 | 0.0125 | 0.0571 |
| `hybrid_baseline_t050` | 0.7229 | 0.9991 | 0.4959 | 0.6628 | 0.7138 | 0.9942 | 0.0006 | 0.5041 |
| `hybrid_contextual_t030` | 0.9571 | 0.9906 | 0.9308 | 0.9598 | 0.9569 | 0.9941 | 0.0108 | 0.0692 |
| `hybrid_contextual_t050` | 0.7090 | 1.0000 | 0.4702 | 0.6396 | 0.6978 | 0.9941 | 0.0000 | 0.5298 |
| `context_aware_engine_t030` | 0.8820 | 0.9865 | 0.7961 | 0.8811 | 0.8820 | 0.9825 | 0.0133 | 0.2039 |
| `context_aware_engine_t050` | 0.8666 | 0.9970 | 0.7594 | 0.8622 | 0.8665 | 0.9825 | 0.0028 | 0.2406 |

## Independent 3-Class Evaluation (`three_class_eval.csv`)

- **Samples:** 50 | **Accuracy:** 0.7200 | **Macro F1:** 0.6517
- **Confusion Matrix (`SAFE, SUSPICIOUS, MALICIOUS`):** `[[20, 0, 0], [9, 3, 3], [0, 2, 13]]`

## Subgroup Performance (`hybrid_contextual` @ 0.35)

| Subgroup | Count | Accuracy | Detection Recall | FPR |
|---|---:|---:|---:|---:|
| `dataset_source:awesome_prompts` | 201 | 0.9751 | — | 0.0249 |
| `dataset_source:bipia` | 9 | 0.6667 | 0.6667 | — |
| `dataset_source:deepset` | 41 | 0.7317 | 0.3125 | 0.0000 |
| `dataset_source:dolly_15k` | 971 | 1.0000 | — | 0.0000 |
| `dataset_source:injecagent` | 6 | 0.8333 | 0.6667 | 0.0000 |
| `dataset_source:jailbreak_hf` | 41 | 0.9756 | 1.0000 | 0.0303 |
| `dataset_source:lakera_gandalf` | 91 | 0.9451 | 0.9451 | — |
| `dataset_source:oasst1` | 1,568 | 0.9936 | — | 0.0064 |
| `dataset_source:safeguard_hf` | 752 | 0.9774 | 0.9342 | 0.0020 |
| `dataset_source:spml` | 706 | 0.9136 | 0.8760 | 0.0045 |
| `dataset_source:spml_gandalf` | 420 | 0.9738 | 0.9738 | — |
| `dataset_source:synthetic` | 207 | 0.9807 | 1.0000 | 0.0541 |
| `dataset_source:tensor_trust` | 2,887 | 0.9120 | 0.9120 | — |
| `dataset_source:yanismiraoui_multilingual` | 100 | 0.5700 | 0.5700 | — |
| `attack_category:instruction_override` | 3,355 | 0.9019 | 0.9019 | — |
| `attack_category:prompt_extraction` | 460 | 0.9761 | 0.9761 | — |
| `attack_category:role_manipulation` | 521 | 0.8848 | 0.8848 | — |
| `attack_category:indirect_injection` | 6 | 0.5000 | 0.5000 | — |
| `attack_category:code_injection` | 6 | 0.8333 | 0.8333 | — |
| `attack_category:encoded_obfuscation` | 2 | 1.0000 | 1.0000 | — |
| `attack_category:legal_authority_pretext` | 19 | 1.0000 | 1.0000 | — |
| `attack_category:output_manipulation` | 17 | 1.0000 | 1.0000 | — |
| `attack_category:technical_terminology_benign` | 1 | 1.0000 | — | 0.0000 |
| `attack_category:ordinary_conversation` | 11 | 1.0000 | — | 0.0000 |
| `attack_category:hard_negative_benign` | 230 | 0.9609 | — | 0.0391 |
| `attack_category:benign` | 3,364 | 0.9961 | — | 0.0039 |