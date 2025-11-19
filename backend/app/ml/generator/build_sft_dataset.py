# backend/app/ml/generator/build_sft_dataset.py

import json
import random
from pathlib import Path

# Auto-detect the backend directory
BACKEND_DIR = Path(__file__).resolve().parents[3]
CACHE_DIR   = BACKEND_DIR / "data" / "cve_cache"
OUT_DIR     = BACKEND_DIR / "data" / "training" / "sft"
OUT_DIR.mkdir(parents=True, exist_ok=True)

print("Building SFT dataset at:", OUT_DIR)


def safe_str(value, default="Unknown"):
    return value.strip() if isinstance(value, str) and value.strip() else default


def cvss_severity(score):
    if score is None: return "Unknown"
    if score < 4.0: return "Low"
    if score < 7.0: return "Medium"
    if score < 9.0: return "High"
    return "Critical"


# -----------------------------------------------------------------------------
# PURE CLEAN TEMPLATE — no hallucinations allowed
# -----------------------------------------------------------------------------
def build_report_template(desc, cwe, score):

    severity = cvss_severity(score)

    return f"""
# Security Vulnerability Report

## Summary
{desc}

## Severity
{severity}

## Technical Details
This vulnerability is associated with weakness category **{cwe}**. 
The issue arises due to improper input validation or unsafe memory handling,
which can allow crafted data to influence program control flow.

## Impact
Successful exploitation may lead to unauthorized access, remote code execution,
privilege escalation, or compromise of system integrity.

## Remediation
Apply vendor patches immediately. Enforce strict input validation, 
use memory-safe APIs, enable defenses such as ASLR and stack canaries, 
and conduct secure code reviews.

---
""".strip()


# -----------------------------------------------------------------------------
# SFT FORMAT (instruction → output)
# -----------------------------------------------------------------------------
def make_instruction(desc):
    return f"""
Generate a clean, professional cybersecurity vulnerability report in strict Markdown format.

Description:
{desc}
""".strip()


# -----------------------------------------------------------------------------
# Build dataset
# -----------------------------------------------------------------------------
def build_sft_dataset():

    ndjson_files = list(CACHE_DIR.glob("*.ndjson"))

    if not ndjson_files:
        print("❌ No CVE cache files found.")
        return

    samples = []

    for file in ndjson_files:
        print("Reading:", file.name)

        for line in open(file, "r", encoding="utf-8"):
            try:
                data = json.loads(line)
            except:
                continue

            desc = safe_str(data.get("description"))
            if desc == "Unknown": 
                continue

            cwe     = safe_str(data.get("weakness"))
            cvss    = data.get("cvss_v3")
            score   = cvss.get("baseScore") if isinstance(cvss, dict) else None

            instruction = make_instruction(desc)
            output      = build_report_template(desc, cwe, score)

            samples.append({
                "instruction": instruction,
                "response": output
            })

    # Add reinforcement sample (perfect template)
    for _ in range(20):
        samples.append({
            "instruction": "Produce a Markdown vulnerability report following the required structure.",
            "response": build_report_template(
                desc="Example vulnerability description.",
                cwe="Unknown",
                score=5
            )
        })

    random.shuffle(samples)

    train = samples[: int(len(samples) * 0.9)]
    valid = samples[ int(len(samples) * 0.9): ]

    train_path = OUT_DIR / "train_sft.jsonl"
    valid_path = OUT_DIR / "valid_sft.jsonl"

    with open(train_path, "w", encoding="utf-8") as f:
        for item in train:
            f.write(json.dumps(item) + "\n")

    with open(valid_path, "w", encoding="utf-8") as f:
        for item in valid:
            f.write(json.dumps(item) + "\n")

    print("✔️ SFT dataset built:")
    print(" →", train_path)
    print(" →", valid_path)


if __name__ == "__main__":
    build_sft_dataset()
