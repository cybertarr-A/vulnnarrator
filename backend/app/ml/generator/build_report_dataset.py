import json
from pathlib import Path
from tqdm import tqdm

BASE = Path(__file__).resolve().parent.parent.parent / "data" / "training" / "sft"
BASE.mkdir(parents=True, exist_ok=True)

CACHE = Path(__file__).resolve().parent.parent.parent / "data" / "cve_cache"
TRAIN_OUT = BASE / "train_sft.jsonl"
VALID_OUT = BASE / "valid_sft.jsonl"

def build_markdown_report(cve_id, desc, cwe, score):
    severity = (
        "Low" if score and score < 4 else
        "Medium" if score and score < 7 else
        "High" if score and score < 9 else
        "Critical"
    ) if score else "Unknown"

    return f"""# Security Vulnerability Report

## Summary
{desc.strip()}

## Severity
{severity} (CVSS {score if score else "N/A"})

## Technical Details
This vulnerability is associated with **{cwe or "Unknown"}**.  
Improper input handling or flawed logic enables unintended behaviors.

## Impact
Successful exploitation may affect confidentiality, integrity, or availability depending on deployment context.

## Remediation
Apply available vendor patches, enable strict input validation, and harden affected components."""

def build_sft_dataset():
    samples = []

    for path in CACHE.glob("*.json"):
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        cve_id = data.get("cve_id", "")
        desc = data.get("description", "")
        cwe = data.get("weakness", "")
        
        cvss3 = data.get("cvss_v3")
        if isinstance(cvss3, dict):
            score = cvss3.get("baseScore")
        else:
            score = None

        if not desc:
            continue

        instruction = (
            "Generate a clean, concise cybersecurity vulnerability report in strict Markdown format."
        )

        response = build_markdown_report(cve_id, desc, cwe, score)

        samples.append({
            "instruction": instruction,
            "response": response
        })

    # Split into 90% train / 10% val
    split = int(len(samples) * 0.9)
    train = samples[:split]
    valid = samples[split:]

    with open(TRAIN_OUT, "w", encoding="utf-8") as f:
        for s in train:
            f.write(json.dumps(s) + "\n")

    with open(VALID_OUT, "w", encoding="utf-8") as f:
        for s in valid:
            f.write(json.dumps(s) + "\n")

    print(f"✔️ Built SFT dataset")
    print(f" → {TRAIN_OUT}")
    print(f" → {VALID_OUT}")
    print(f"Total Samples: {len(samples)}")


if __name__ == "__main__":
    build_sft_dataset()
