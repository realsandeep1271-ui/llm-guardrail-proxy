"""FastAPI Zero-Trust Reverse Proxy for LLM and RAG applications."""

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
import httpx
from pydantic import BaseModel, Field

from app.guardrail import AuditTracker, inspect_messages, sanitize_output

UPSTREAM_LLM_URL = os.getenv("UPSTREAM_LLM_URL", "").strip()
UPSTREAM_API_KEY = os.getenv("UPSTREAM_API_KEY", "").strip()
MAX_PROMPT_CHARS = int(os.getenv("MAX_PROMPT_CHARS", "8000"))

app = FastAPI(
    title="Zero-Trust LLM Guardrail Proxy",
    version="1.0.0",
    description="Input prompt-injection firewall and output PII/XSS redaction proxy mapped to OWASP LLM Top 10 (2026).",
)
audit = AuditTracker()


class ChatMessage(BaseModel):
    """Single OpenAI-compatible chat message."""

    role: str = Field(..., examples=["user"])
    content: str = Field(..., examples=["Summarize OWASP LLM01 briefly."])


class ChatCompletionRequest(BaseModel):
    """OpenAI-compatible chat completion payload."""

    model: str = Field(default="gpt-4o-mini")
    messages: list[ChatMessage] = Field(..., min_length=1)
    temperature: float | None = Field(default=0.2)


def _mock_llm_response(request: ChatCompletionRequest) -> dict[str, Any]:
    """Local safe responder used when UPSTREAM_LLM_URL is unset for zero-dependency testing."""
    last_user_msg = next(
        (m.content for m in reversed(request.messages) if m.role == "user"),
        request.messages[-1].content,
    )
    return {
        "id": "guardrail-demo-001",
        "object": "chat.completion",
        "model": request.model,
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": f"[Demo Upstream] Processed safely: {last_user_msg}",
                },
                "finish_reason": "stop",
            }
        ],
    }


async def _forward_to_upstream(payload: dict[str, Any]) -> dict[str, Any]:
    """Forward validated requests to a configured OpenAI-compatible upstream endpoint."""
    headers = {"Content-Type": "application/json"}
    if UPSTREAM_API_KEY:
        headers["Authorization"] = f"Bearer {UPSTREAM_API_KEY}"

    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(UPSTREAM_LLM_URL, json=payload, headers=headers)
        if resp.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Upstream LLM returned {resp.status_code}")
        return resp.json()


@app.get("/health")
def health() -> dict[str, Any]:
    """Health check and upstream mode indicator."""
    return {
        "status": "ok",
        "mode": "upstream_proxy" if UPSTREAM_LLM_URL else "demo_local",
        "max_prompt_chars": MAX_PROMPT_CHARS,
    }


@app.get("/v1/audit/stats")
def audit_stats() -> dict[str, Any]:
    """Return blocked request counts, redaction telemetry, and recent events."""
    return audit.snapshot()


@app.post("/v1/chat/completions")
async def proxy_chat_completions(request: ChatCompletionRequest) -> JSONResponse:
    """Enforce input guardrails before LLM inference and redact sensitive outputs afterward."""
    audit.total_requests += 1
    raw_messages = [m.model_dump() for m in request.messages]

    inspection = inspect_messages(raw_messages, max_chars=MAX_PROMPT_CHARS)
    if not inspection.allowed:
        audit.blocked_requests += 1
        audit.record_event(
            "BLOCKED_INPUT",
            {"risk_score": inspection.risk_score, "findings": inspection.findings},
        )
        return JSONResponse(
            status_code=403,
            content={
                "error": "Blocked by Zero-Trust LLM Guardrail",
                "risk_score": inspection.risk_score,
                "findings": inspection.findings,
                "guardrail_latency_ms": inspection.latency_ms,
            },
        )

    upstream_data = (
        await _forward_to_upstream(request.model_dump())
        if UPSTREAM_LLM_URL
        else _mock_llm_response(request)
    )

    total_redactions = 0
    all_redaction_events: list[dict[str, str]] = []
    for choice in upstream_data.get("choices", []):
        msg = choice.get("message", {})
        content = msg.get("content")
        if isinstance(content, str):
            san = sanitize_output(content)
            msg["content"] = san.sanitized_text
            total_redactions += san.redacted_count
            all_redaction_events.extend(san.redactions)

    if total_redactions > 0:
        audit.redacted_responses += 1
        audit.redacted_items_total += total_redactions
        audit.record_event(
            "REDACTED_OUTPUT",
            {"count": total_redactions, "redactions": all_redaction_events},
        )

    upstream_data["guardrail"] = {
        "status": "passed",
        "input_latency_ms": inspection.latency_ms,
        "output_redactions": total_redactions,
    }
    return JSONResponse(status_code=200, content=upstream_data)
