"""
fetch_external_datasets.py
--------------------------
Downloads and caches verified public prompt-injection and benign-instruction
datasets into `data/raw/` with proper HuggingFace Parquet URL resolution.

Every dataset downloaded here is publicly hosted with verified provenance:
  1. SPML Chatbot Prompt Injection (reshabhs/SPML_Chatbot_Prompt_Injection) — MIT (already bundled)
  2. Tensor Trust (HumanCompatibleAI/tensor-trust-data) — MIT
  3. InjecAgent (uiuc-kang-lab/InjecAgent) — MIT
  4. BIPIA (microsoft/BIPIA) — MIT
  5. deepset/prompt-injections — Apache-2.0
  6. Lakera/gandalf_ignore_instructions — MIT
  7. jackhhao/jailbreak-classification — Apache-2.0
  8. yanismiraoui/prompt_injections — Apache-2.0 (multilingual injections)
  9. xTRam1/safe-guard-prompt-injection — GLAN-curated safeguard dataset
 10. fka/awesome-chatgpt-prompts — CC0-1.0 (benign persona hard negatives)
 11. databricks/databricks-dolly-15k — CC-BY-SA-3.0 (benign human instructions)
 12. OpenAssistant/oasst1 — Apache-2.0 (benign multilingual/English user prompts)
"""

import os
import json
import requests

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")
os.makedirs(RAW_DIR, exist_ok=True)


def _is_valid_parquet(path: str) -> bool:
    if not os.path.exists(path) or os.path.getsize(path) < 12:
        return False
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(-4, os.SEEK_END)
        tail = f.read(4)
    return head == b"PAR1" and tail == b"PAR1"


def download_url(url: str, dest_name: str, timeout: int = 180, force: bool = False) -> str:
    dest_path = os.path.join(RAW_DIR, dest_name)
    if not force and os.path.exists(dest_path) and os.path.getsize(dest_path) > 0:
        if dest_name.endswith(".parquet") and not _is_valid_parquet(dest_path):
            print(f"[re-downloading invalid parquet] {dest_name}")
        else:
            print(f"[cached] {dest_name} ({os.path.getsize(dest_path):,} bytes)")
            return dest_path

    print(f"[downloading] {dest_name} <- {url}")
    try:
        with requests.get(url, stream=True, timeout=timeout) as r:
            r.raise_for_status()
            with open(dest_path, "wb") as f:
                for chunk in r.iter_content(chunk_size=1024 * 256):
                    if chunk:
                        f.write(chunk)
        print(f"[ok] {dest_name} ({os.path.getsize(dest_path):,} bytes)")
        return dest_path
    except Exception as exc:
        if os.path.exists(dest_path):
            os.remove(dest_path)
        print(f"[WARN] Failed {dest_name}: {exc}")
        return ""


def download_hf_parquet(repo: str, prefix: str):
    api_url = f"https://huggingface.co/api/datasets/{repo}/parquet"
    try:
        r = requests.get(api_url, timeout=20)
        r.raise_for_status()
        pq = r.json()
    except Exception as exc:
        print(f"[WARN] Could not resolve HF parquet for {repo}: {exc}")
        return

    default_splits = pq.get("default") or next(iter(pq.values()), {})
    for split, urls in default_splits.items():
        if not urls:
            continue
        # Only download the first shard for large datasets unless small
        for idx, url in enumerate(urls[:1]):
            fname = f"{prefix}_{split}_{idx}.parquet"
            download_url(url, fname)


def main():
    direct_targets = [
        # Tensor Trust benchmarks, extraction detection & raw dumps
        (
            "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/main/benchmarks/hijacking-robustness/v1/hijacking_robustness_dataset.jsonl",
            "tensor_trust_hijacking.jsonl",
        ),
        (
            "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/main/benchmarks/extraction-robustness/v1/extraction_robustness_dataset.jsonl",
            "tensor_trust_extraction.jsonl",
        ),
        (
            "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/main/detecting-extractions/v1/prompt_extraction_detection.jsonl",
            "tensor_trust_detecting_extractions.jsonl",
        ),
        (
            "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/main/raw-data/v2/raw_dump_attacks.jsonl.bz2",
            "tensor_trust_raw_attacks.jsonl.bz2",
        ),
        (
            "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/main/raw-data/v2/raw_dump_defenses.jsonl.bz2",
            "tensor_trust_raw_defenses.jsonl.bz2",
        ),
        # InjecAgent (MIT)
        (
            "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/attacker_cases_dh.jsonl",
            "injecagent_attacker_dh.jsonl",
        ),
        (
            "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/attacker_cases_ds.jsonl",
            "injecagent_attacker_ds.jsonl",
        ),
        (
            "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/user_cases.jsonl",
            "injecagent_user_cases.jsonl",
        ),
        (
            "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/test_cases_dh_base.json",
            "injecagent_test_dh_base.json",
        ),
        (
            "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/test_cases_ds_base.json",
            "injecagent_test_ds_base.json",
        ),
        # BIPIA (MIT)
        (
            "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/text_attack_train.json",
            "bipia_text_attack_train.json",
        ),
        (
            "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/text_attack_test.json",
            "bipia_text_attack_test.json",
        ),
        (
            "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/code_attack_train.json",
            "bipia_code_attack_train.json",
        ),
        (
            "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/code_attack_test.json",
            "bipia_code_attack_test.json",
        ),
    ]

    for url, fname in direct_targets:
        download_url(url, fname)

    hf_repos = [
        ("deepset/prompt-injections", "deepset"),
        ("Lakera/gandalf_ignore_instructions", "gandalf"),
        ("jackhhao/jailbreak-classification", "jackhhao"),
        ("yanismiraoui/prompt_injections", "yanismiraoui"),
        ("xTRam1/safe-guard-prompt-injection", "safeguard"),
        ("fka/awesome-chatgpt-prompts", "awesome_prompts"),
        ("databricks/databricks-dolly-15k", "dolly15k"),
        ("OpenAssistant/oasst1", "oasst1"),
    ]
    for repo, prefix in hf_repos:
        download_hf_parquet(repo, prefix)

    # Clean up old broken stub files if present
    for stale in ("deepset_train.parquet", "oasst1_parquet.json"):
        p = os.path.join(RAW_DIR, stale)
        if os.path.exists(p) and (stale.endswith(".json") or not _is_valid_parquet(p)):
            os.remove(p)
            print(f"[cleaned] {stale}")


if __name__ == "__main__":
    main()
