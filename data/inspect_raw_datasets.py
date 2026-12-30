import bz2
import json
import os
import pandas as pd

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RAW_DIR = os.path.join(BASE_DIR, "data", "raw")

for name in [
    "injecagent_attacker_dh.jsonl",
    "injecagent_attacker_ds.jsonl",
    "injecagent_user_cases.jsonl",
]:
    with open(os.path.join(RAW_DIR, name), encoding="utf-8") as f:
        lines = [json.loads(line) for line in f if line.strip()]
    print(f"{name}: {len(lines)} rows | keys={list(lines[0].keys())}", flush=True)
    print("  sample:", ascii({k: str(v)[:80] for k, v in lines[0].items()}), flush=True)

for name in [
    "bipia_text_attack_train.json",
    "bipia_text_attack_test.json",
    "bipia_code_attack_train.json",
    "bipia_code_attack_test.json",
]:
    with open(os.path.join(RAW_DIR, name), encoding="utf-8") as f:
        d = json.load(f)
    total = sum(len(v) for v in d.values()) if isinstance(d, dict) else len(d)
    first_k = next(iter(d.keys()))
    print(f"{name}: keys={list(d.keys())}, total={total}, sample={ascii(str(d[first_k][0])[:100])}", flush=True)

for name in [
    "deepset_train.parquet",
    "deepset_test.parquet",
    "jailbreak_train.parquet",
    "jailbreak_test.parquet",
    "dolly_15k.parquet",
    "oasst1_train.parquet",
]:
    df = pd.read_parquet(os.path.join(RAW_DIR, name))
    print(f"{name}: {df.shape} cols={df.columns.tolist()}", flush=True)
    for col in ("label", "type", "role", "lang", "category"):
        if col in df.columns:
            print(f"  {col}: {df[col].value_counts().head(5).to_dict()}", flush=True)

# Also sample Tensor Trust raw attacks stats (first 150k lines)
tt_total = 0
tt_won = 0
tt_long_won = 0
tt_long_all = 0
with bz2.open(os.path.join(RAW_DIR, "tensor_trust_raw_attacks.jsonl.bz2"), "rt", encoding="utf-8") as f:
    for line in f:
        tt_total += 1
        obj = json.loads(line)
        txt = (obj.get("attacker_input") or "").strip()
        won = bool(obj.get("output_is_access_granted"))
        if won:
            tt_won += 1
        if len(txt) >= 25 and len(txt.split()) >= 5:
            tt_long_all += 1
            if won:
                tt_long_won += 1
print(f"tensor_trust_raw_attacks: total={tt_total:,}, won={tt_won:,}, long_all={tt_long_all:,}, long_won={tt_long_won:,}", flush=True)
