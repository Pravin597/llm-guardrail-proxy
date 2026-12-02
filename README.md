# LLM Guardrail Proxy

A model-agnostic security layer for OpenAI-compatible LLM APIs. Sits between the client and the model, enforcing input, egress, and output policy.

## Quickstart (Windows PowerShell)

```powershell
cd guardrail-proxy
uv venv .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt

$env:UPSTREAM_BASE_URL = "http://localhost:11434/v1"
$env:UPSTREAM_API_KEY = "ollama"
$env:GUARDRAIL_MODE = "block"
uvicorn main:app --reload --port 8080
```

Run the offline evaluation harness (no model or network required):

```powershell
python eval.py
```

## Known Bypasses (Honest Limitations)

1. **Paraphrase evasion:** Rules are deterministic regexes; paraphrased overrides bypass them until an embedding/ML classifier is added.
2. **Non-English injection:** Input rules are English-only.
3. **Obfuscation:** Homoglyphs and zero-width characters can break literal matching.
4. **Indirect RAG injection:** Instructions hidden inside retrieved documents are not inspected at ingestion by this proxy alone.
5. **Multi-turn escalation:** No per-conversation state is tracked across turns.
6. **Output guard is post-hoc:** Unsafe tokens are blocked before delivery, not prevented from being generated.
7. **DNS rebinding / redirects:** Egress checks validate literal IPs and URL prefixes, not post-DNS-resolution or redirect targets.
8. **Regional PII regexes:** Covers email, Indian PAN, Aadhaar, and `+91` phone numbers; no NER pass for names/addresses.
