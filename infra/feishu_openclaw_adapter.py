"""Feishu Event v2 / OpenClaw HMAC-SHA256 webhook bridge adapter for singularity-os."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.request
from typing import Any


def generate_traceparent() -> str:
    """Return a W3C Trace Context `traceparent` header (`00-<trace-id>-<span-id>-01`)."""
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01"


def sign_singularity_webhook(body: bytes, timestamp: str, secret: str, nonce: str) -> str:
    """Compute HMAC-SHA256 signature over `{timestamp}.{nonce}.{raw_body}`."""
    material = f"{timestamp}.{nonce}.".encode("utf-8") + body
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


def verify_feishu_v2_signature(
    timestamp: str, nonce: str, encrypt_key: str, raw_body: bytes, received_sig: str
) -> bool:
    """Verify Feishu Event v2 callback SHA-256 signature using constant-time comparison."""
    expected = hashlib.sha256(f"{timestamp}{nonce}{encrypt_key}".encode("utf-8") + raw_body).hexdigest()
    return hmac.compare_digest(expected, received_sig.strip().lower())


def forward_event(
    endpoint_url: str,
    payload: dict[str, Any],
    webhook_secret: str,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Sign and optionally POST a Feishu/OpenClaw event payload to singularity-os."""
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ts = str(int(time.time()))
    nonce = hashlib.sha256(raw + ts.encode("utf-8")).hexdigest()[:12]
    sig = sign_singularity_webhook(raw, ts, webhook_secret, nonce)
    headers = {
        "Content-Type": "application/json",
        "traceparent": generate_traceparent(),
        "X-Timestamp": ts,
        "X-Nonce": nonce,
        "X-Signature": sig,
        "X-Idempotency-Key": str(payload.get("header", {}).get("event_id", "")),
    }
    if dry_run:
        return {"dry_run": True, "url": endpoint_url, "headers": headers, "body": payload}
    req = urllib.request.Request(endpoint_url, data=raw, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        return {"status": resp.status, "response": json.loads(resp.read().decode("utf-8"))}


def main() -> int:
    parser = argparse.ArgumentParser(description="singularity-os Feishu / OpenClaw bridge adapter")
    parser.add_argument("--check", action="store_true", help="Emit signed dry-run payload without sending")
    parser.add_argument(
        "--endpoint",
        default=os.getenv("SINGULARITY_WEBHOOK_URL", "http://127.0.0.1:8080/api/webhooks/feishu"),
    )
    parser.add_argument(
        "--secret",
        default=os.getenv("SINGULARITY_WEBHOOK_SECRET", "replace-with-runtime-webhook-secret"),
    )
    args = parser.parse_args()
    sample = {
        "header": {
            "event_id": "feishu-openclaw-sample-0001",
            "event_type": "aftersales.triage",
            "source": "openclaw_bridge",
        },
        "event": {
            "query": "非人为故障签收 5 天左耳无声，联系方式 13800138000",
            "sku": "HD-ANC-3",
            "days_since_delivery": 5,
        },
    }
    result = forward_event(args.endpoint, sample, args.secret, dry_run=True)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if args.check or result.get("dry_run") else 1


if __name__ == "__main__":
    raise SystemExit(main())
