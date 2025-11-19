from pathlib import Path
from transformers import AutoTokenizer, AutoModelForCausalLM, pipeline

MODEL_ROOT = Path(__file__).resolve().parent / "sft_model"
TOKENIZER_DIR = MODEL_ROOT / "tokenizer"
MODEL_DIR = MODEL_ROOT / "model"

print("[VulnNarrator] Loading tokenizer from:", TOKENIZER_DIR)
print("[VulnNarrator] Loading model from:", MODEL_DIR)

tokenizer = AutoTokenizer.from_pretrained(TOKENIZER_DIR, local_files_only=True)
model = AutoModelForCausalLM.from_pretrained(MODEL_DIR, local_files_only=True)

generator = pipeline(
    "text-generation",
    model=model,
    tokenizer=tokenizer,
    device=0 if model.device.type == "cuda" else -1,
    max_new_tokens=300
)


def generate_vuln_report(description: str) -> str:
    prompt = f"""
### Instruction:
Generate a clean, concise cybersecurity vulnerability report in strict Markdown format.

### Description:
{description}

### Response:
"""

    out = generator(
        prompt,
        temperature=0.3,
        top_k=30,
        top_p=0.85,
        repetition_penalty=2.2,
        no_repeat_ngram_size=4,
    )[0]["generated_text"]

    # Clean slice
    if "### Response:" in out:
        out = out.split("### Response:")[1].strip()

    return out
