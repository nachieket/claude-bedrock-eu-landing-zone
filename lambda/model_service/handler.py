"""Northbridge model service: calls Claude on Bedrock through the private endpoint.

Invoked from the laptop with `aws lambda invoke`. It runs inside private subnets with
no internet route; its only way to Bedrock is the bedrock-runtime interface endpoint
(the IAM policy requires aws:SourceVpce, so a call from anywhere else is denied).

Event:  {"prompt": "...", "correlation_id": "<id from the gateway audit log>",
         "model_id": "<optional; must be in ALLOWED_MODEL_IDS>"}
Return: {"correlation_id", "bedrock_request_id", "model_id", "text", "usage",
         "request_metadata_logged"}

The correlation ID is sent as Converse `requestMetadata` so it can appear in the
invocation logs. If this SDK or model refuses that field, the call is retried without
it and `request_metadata_logged` is false: join the logs on `bedrock_request_id` instead.
Verify which applies in your account before relying on it.
"""

from __future__ import annotations

import os
import re
from typing import Any

import boto3
from botocore.exceptions import ParamValidationError

# fullmatch, not match: "$" would accept a trailing newline (log-line injection).
_CORRELATION_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
_client = None


def _bedrock() -> Any:
    global _client
    if _client is None:
        _client = boto3.client("bedrock-runtime", region_name=os.environ.get("BEDROCK_REGION", "eu-west-2"))
    return _client


def handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    prompt = str(event.get("prompt", "")).strip()
    if not prompt or len(prompt) > 20_000:
        return {"error": "prompt must be a non-empty string up to 20,000 characters"}
    correlation_id = str(event.get("correlation_id", ""))
    if not _CORRELATION_RE.fullmatch(correlation_id):
        return {"error": "correlation_id must be 1-64 characters of letters, digits or hyphens"}
    default_model = os.environ["MODEL_ID"]
    allowed = {m.strip() for m in os.environ.get("ALLOWED_MODEL_IDS", default_model).split(",") if m.strip()}
    model_id = str(event.get("model_id") or default_model)
    if model_id not in allowed:
        return {"error": "model_id is not on this service's allowlist"}

    request: dict[str, Any] = {
        "modelId": model_id,
        "messages": [{"role": "user", "content": [{"text": prompt}]}],
        "inferenceConfig": {"maxTokens": 512},
    }
    metadata_logged = True
    try:
        response = _bedrock().converse(**request, requestMetadata={"correlation_id": correlation_id})
    except ParamValidationError:
        metadata_logged = False
        response = _bedrock().converse(**request)

    blocks = response.get("output", {}).get("message", {}).get("content", [])
    return {
        "correlation_id": correlation_id,
        "bedrock_request_id": response.get("ResponseMetadata", {}).get("RequestId"),
        "model_id": model_id,
        "text": "".join(b.get("text", "") for b in blocks),
        "usage": response.get("usage", {}),
        "request_metadata_logged": metadata_logged,
    }
