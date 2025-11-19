# backend/app/ml/classifier/build_from_json.py

import json
import pandas as pd
from pathlib import Path

# --------------------------------------------------------------------
# AUTO-DETECT THE CORRECT PATHS
# --------------------------------------------------------------------
# This file lives at:
#   vulnnarrator/backend/app/ml/classifier/build_from_json.py
#
# So:
#   parents[0] → classifier/
#   parents[1] → ml/
#   parents[2] → app/
#   parents[3] → backend/    <-- WE WANT THIS
#
BACKEND_DIR = Path(__file__).resolve().parents[3]

CACHE_DIR = BACKEND_DIR / "data" / "cve_cache"
OUT_DIR   = BACKEND_DIR / "data" / "training" / "classifier"

OUT_DIR.mkdir(parents=True, exist_ok=True)

print("🔍 BACKEND_DIR =", BACKEND_DIR)
print("🔍 CACHE_DIR   =", CACHE_DIR)
print("🔍 OUT_DIR     =", OUT_DIR)


# --------------------------------------------------------------------
# CVSS Score → 4-class severity label
# --------------------------------------------------------------------
def cvss_to_label(score):
    if score is None:
        return None
    if score < 4.0:
        return 0  # Low
    elif score < 7.0:
        return 1  # Medium
    elif score < 9.0:
        return 2  # High
    return 3      # Critical


# --------------------------------------------------------------------
# MAIN DATASET BUILDER
# --------------------------------------------------------------------
def build_dataset_from_json():
    files = list(CACHE_DIR.glob("*.ndjson"))

    if not files:
        print(f"❌ No .ndjson files found in {CACHE_DIR}")
        return

    print(f"📥 Found {len(files)} cached CVE files in {CACHE_DIR}")

    records = []

    for fpath in files:
        print(f"🔍 Reading {fpath.name} ...")
        with open(fpath, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    data = json.loads(line)
                except:
                    continue

                desc = data.get("description", "")
                cvss3 = data.get("cvss_v3")
                score = None

                if isinstance(cvss3, dict):
                    score = cvss3.get("baseScore")

                label = cvss_to_label(score)

                if desc and label is not None:
                    records.append({
                        "text": desc,
                        "label": label,
                        "cve_id": data.get("cve_id")
                    })

    print(f"✔️ Loaded {len(records)} CVEs from JSON")

    if not records:
        print("❌ No usable CVE entries found (missing cvss scores?)")
        return

    df = pd.DataFrame(records)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)

    train = df.sample(frac=0.8, random_state=42)
    valid = df.drop(train.index)

    train_path = OUT_DIR / "train.csv"
    valid_path = OUT_DIR / "valid.csv"

    train.to_csv(train_path, index=False)
    valid.to_csv(valid_path, index=False)

    print("📁 Saved dataset:")
    print(f"   → {train_path} ({len(train)} rows)")
    print(f"   → {valid_path} ({len(valid)} rows)")


if __name__ == "__main__":
    build_dataset_from_json()
