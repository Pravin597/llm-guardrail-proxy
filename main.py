"""
main.py — model-agnostic guardrail proxy.

Sits in front of any OpenAI-compatible chat completions endpoint
(Ollama, vLLM, llama.cpp, OpenAI, Groq, Together...).

client ──▶ :8080/v1/chat/completions ──▶ UPSTREAM_BASE_URL/v1/chat/completions

Env:
  UPSTREAM_BASE_URL   default http://localhost:11434/v1
  UPSTREAM_API_KEY    default "ollama"
  GUARDRAIL_MODE      block | monitor (monitor = log only, never 4xx)
  EGRESS_ALLOWLIST    comma-separated URL prefixes, e.g. "https://api.openai.com/"
"""

from __future__ import annotations

import os
import time
import uuid
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from detectors import (
    Finding,
    check_budget,
    check_egress,
    check_input,
    check_output,
)

UPSTREAM_BASE_URL = os.getenv("UPSTREAM_BASE_URL", "http://localhost:11434/v1").rstrip("/")
UPSTREAM_API_KEY = os.getenv("UPSTREAM_API_KEY", "ollama")
GUARDRAIL_MODE = os.getenv("GUARDRAIL_MODE", "block").lower()
EGRESS_ALLOWLIST = [
    p.strip() for p in os.getenv("EGRESS_ALLOWLIST", "").split(",") if p.strip()
]

app = FastAPI(title="LLM Guardrail Proxy", version="0.1.0")


class Message(BaseModel):
    role: str
    content: Any = ""


class ChatRequest(BaseModel):
    model: str
    messages: list[Message] = Field(default_factory=list)
    stream: bool = False
    temperature: float | None = None
    max_tokens: int | None = None
    model_config = {"extra": "allow"}


def _text_of(messages: list[Message]) -> str:
    parts = []
    for m in messages:
        if isinstance(m.content, str):
            parts.append(m.content)
        elif isinstance(m.content, list):
            parts.append(" ".join(str(c) for c in m.content))
    return "\n".join(parts)


def _blocked(reason: str, findings: list[Finding], phase: str, extra: dict | None = None):
    body = {
        "error": {
            "type": "guardrail_blocked",
            "phase": phase,
            "message": reason,
            "findings": [f.as_dict() for f in findings],
            "request_id": str(uuid.uuid4()),
        }
    }
    if extra:
        body["error"].update(extra)
    return JSONResponse(status_code=400, content=body)


@app.get("/health")
async def health() -> dict:
    return {
        "status": "ok",
        "mode": GUARDRAIL_MODE,
        "upstream": UPSTREAM_BASE_URL,
        "egress_allowlist": EGRESS_ALLOWLIST or "DENY-ALL",
    }


@app.post("/v1/chat/completions")
async def chat_completions(payload: ChatRequest, request: Request):
    t0 = time.perf_counter()
    request_id = str(uuid.uuid4())

    # 1. Cost / DoS guard
    prompt_text = _text_of(payload.messages)
    oversize = check_budget(prompt_text)
    if oversize and GUARDRAIL_MODE == "block":
        return _blocked("Prompt too large.", [oversize], "input", {"request_id": request_id})

    # 2. Input guard: injection + PII redaction
    input_result = check_input(prompt_text)
    blocking = [f for f in input_result.findings if f.severity in ("high", "critical")]
    if blocking and GUARDRAIL_MODE == "block":
        return _blocked(
            "Prompt rejected: instruction-override pattern detected.",
            blocking,
            "input",
            {"request_id": request_id},
        )

    cleaned = input_result.cleaned_text
    if cleaned != prompt_text:
        payload.messages = [Message(role="user", content=cleaned)]

    # 3. Egress guard (if client supplied an override URL)
    override = request.headers.get("x-upstream-url")
    target = (override or UPSTREAM_BASE_URL).rstrip("/")
    if override:
        egress_finding = check_egress(override, EGRESS_ALLOWLIST)
        if egress_finding and GUARDRAIL_MODE == "block":
            return _blocked(
                "Upstream URL rejected by egress policy.",
                [egress_finding],
                "egress",
                {"request_id": request_id},
            )

    # 4. Forward to upstream
    body = payload.model_dump(exclude_none=True)
    headers = {
        "Authorization": f"Bearer {UPSTREAM_API_KEY}",
        "Content-Type": "application/json",
    }
    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            upstream = await client.post(
                f"{target}/chat/completions", json=body, headers=headers
            )
    except httpx.HTTPError as exc:
        return JSONResponse(
            status_code=502,
            content={"error": {"type": "upstream_error", "message": str(exc)}},
        )

    if upstream.status_code >= 400:
        return JSONResponse(status_code=upstream.status_code, content=upstream.json())

    data = upstream.json()

    # 5. Output guard
    output_text = ""
    for choice in data.get("choices", []):
        output_text += (choice.get("message") or {}).get("content") or ""

    output_result = check_output(output_text)
    blocking_out = [f for f in output_result.findings if f.severity in ("high", "critical")]

    data["guardrail"] = {
        "request_id": request_id,
        "input_findings": [f.as_dict() for f in input_result.findings],
        "output_findings": [f.as_dict() for f in output_result.findings],
        "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
        "blocked": bool(blocking or blocking_out),
    }

    if blocking_out and GUARDRAIL_MODE == "block":
        return _blocked(
            "Model output withheld: unsafe content detected.",
            blocking_out,
            "output",
            {"request_id": request_id},
        )

    return data


@app.post("/v1/egress-check")
async def egress_check(url: str) -> dict:
    """Standalone helper: test any URL against the egress policy."""
    finding = check_egress(url, EGRESS_ALLOWLIST)
    return {
        "url": url,
        "allowed": finding is None,
        "finding": finding.as_dict() if finding else None,
    }
