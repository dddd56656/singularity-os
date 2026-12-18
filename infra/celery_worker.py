"""Celery worker blueprint for asynchronous document ingestion, OCR, and KG triple tasks.

Single-host mode (no Redis/Celery required):
    Call `run_ingest_task_sync(source_path, out_dir)` directly.

Multi-service mode (`infra/docker/docker-compose.yml --profile scale`):
    celery -A infra.celery_worker:celery_app worker --loglevel=info --concurrency=2
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/0")
RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")
DEFAULT_OCR_BACKEND = os.getenv("SINGULARITY_OCR_BACKEND", "mock")


def run_ingest_task_sync(
    source_path: str,
    out_dir: str,
    *,
    ocr_backend: str = DEFAULT_OCR_BACKEND,
    db_path: str | None = None,
) -> dict[str, Any]:
    """Run document ingestion synchronously for local tests or Celery task delegation.

    When `singularity.kernel` and `singularity.brain.knowledge` are available and `db_path`
    is provided, delegates ingestion to `KnowledgeEngine`; otherwise emits a deterministic
    manifest artifact without external dependencies.
    """
    src = Path(source_path)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    raw_bytes = src.read_bytes()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    result: dict[str, Any] = {
        "source_file": str(src),
        "sha256": sha256_hex,
        "size_bytes": len(raw_bytes),
        "ocr_backend": ocr_backend,
        "timestamp": int(time.time()),
        "mode": "manifest_only",
    }

    if db_path:
        try:
            from singularity.brain.knowledge import KnowledgeEngine  # type: ignore[import-not-found]
            from singularity.kernel import SingularityDB  # type: ignore[import-not-found]

            db = SingularityDB(db_path)
            try:
                engine = KnowledgeEngine(db)
                ingest_fn = getattr(engine, "ingest_file", None)
                if callable(ingest_fn):
                    result["ingest_output"] = ingest_fn(str(src))
                    result["mode"] = "knowledge_engine"
            finally:
                db.close()
        except Exception as exc:  # pragma: no cover - optional runtime integration
            result["integration_note"] = f"KnowledgeEngine unavailable: {exc}"

    manifest_path = out / f"{src.stem}.ingest.json"
    manifest_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    result["manifest_path"] = str(manifest_path)
    return result


def _create_celery_app() -> Any:
    try:
        from celery import Celery  # type: ignore[import-not-found]
    except ImportError:
        return None

    app = Celery("singularity_os", broker=BROKER_URL, backend=RESULT_BACKEND)
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_acks_late=True,
        worker_prefetch_multiplier=1,
        timezone="UTC",
        enable_utc=True,
    )

    @app.task(name="singularity.ingest_document", bind=True, max_retries=2, default_retry_delay=10)
    def ingest_document(
        self: Any,
        source_path: str,
        out_dir: str,
        ocr_backend: str = DEFAULT_OCR_BACKEND,
        db_path: str | None = None,
    ) -> dict[str, Any]:
        return run_ingest_task_sync(source_path, out_dir, ocr_backend=ocr_backend, db_path=db_path)

    @app.task(name="singularity.ocr_page")
    def ocr_page(image_path: str, page_number: int, ocr_backend: str = DEFAULT_OCR_BACKEND) -> dict[str, Any]:
        path = Path(image_path)
        payload = path.read_bytes()
        return {
            "image_file": path.name,
            "page_number": page_number,
            "ocr_backend": ocr_backend,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "status": "queued_ocr_stub",
        }

    return app


celery_app = _create_celery_app()
