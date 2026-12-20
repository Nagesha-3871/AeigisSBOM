from huggingface_hub import snapshot_download
import os

# 10 tiny real models (all <50MB, safe for old laptop)
MODELS = [
    ("hf-internal-testing/tiny-random-LlamaForCausalLM", "real1"),
    ("hf-internal-testing/tiny-random-BertModel", "real2"),
    ("hf-internal-testing/tiny-random-GPT2LMHeadModel", "real3"),
    ("hf-internal-testing/tiny-random-GPTNeoForCausalLM", "real4"),
    ("hf-internal-testing/tiny-random-T5ForConditionalGeneration", "real5"),
    ("hf-internal-testing/tiny-random-DistilBertForSequenceClassification", "real6"),
    ("hf-internal-testing/tiny-random-RobertaForSequenceClassification", "real7"),
    ("hf-internal-testing/tiny-random-MistralForCausalLM", "real8"),
    ("hf-internal-testing/tiny-random-Qwen2ForCausalLM", "real9"),
    ("hf-internal-testing/tiny-random-OPTForCausalLM", "real10"),
]

os.makedirs("testdata", exist_ok=True)

for repo, name in MODELS:
    target = f"testdata/{name}"
    if os.path.exists(target) and os.listdir(target):
        print(f"SKIP {name} (already exists)")
        continue
    try:
        print(f"Downloading {repo} -> {target}")
        snapshot_download(repo_id=repo, local_dir=target)
        print(f"  done")
    except Exception as e:
        print(f"  FAILED: {e}")

print("\nAll downloads complete.")