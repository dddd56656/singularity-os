"""Tamper-evident SHA-256 hash-chained ``EvidenceLedger`` backed by ``SingularityDB``.

Every appended entry links cryptographically to its predecessor via ``prev_hash`` and
commits canonical JSON with ``allow_nan=False`` so ``NaN``/``Infinity`` values are
rejected on write and caught as corruption on ``verify_chain()``.
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import sqlite3
import time
from typing import Any

from .db import SingularityDB

GENESIS_HASH = "0" * 64


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant detected: {token}")


def _canonical_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(
        dict(payload),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def _compute_entry_hash(
    seq: int,
    prev_hash: str,
    kind: str,
    actor: str,
    created_at: float,
    payload_json: str,
) -> str:
    material = f"{seq}|{prev_hash}|{kind}|{actor}|{created_at:.6f}|{payload_json}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class EvidenceLedger:
    """Append-only SHA-256 hash-chained evidence ledger stored in ``evidence_ledger``."""

    def __init__(self, db: SingularityDB) -> None:
        self.db = db

    @staticmethod
    def _row_to_entry(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        item = dict(row)
        item["payload"] = json.loads(item["payload_json"], parse_constant=_reject_non_finite)
        return item

    def append(
        self,
        kind: str,
        payload_dict: Mapping[str, Any],
        actor: str = "system",
        *,
        now: float | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        """Append a cryptographically chained evidence record and return the stored entry."""
        clean_kind = str(kind).strip()
        clean_actor = str(actor).strip() or "system"
        if not clean_kind:
            raise ValueError("kind must be non-empty")
        payload_json = _canonical_json(payload_dict)
        ts = round(time.time() if now is None else float(now), 6)

        def _do(c: sqlite3.Connection) -> dict[str, Any]:
            prev_row = c.execute(
                "SELECT seq, entry_hash FROM evidence_ledger ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(prev_row["entry_hash"]) if prev_row is not None else GENESIS_HASH
            next_seq = (int(prev_row["seq"]) + 1) if prev_row is not None else 1
            entry_hash = _compute_entry_hash(next_seq, prev_hash, clean_kind, clean_actor, ts, payload_json)
            c.execute(
                """
                INSERT INTO evidence_ledger
                    (seq, kind, actor, payload_json, prev_hash, entry_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, clean_kind, clean_actor, payload_json, prev_hash, entry_hash, ts),
            )
            return {
                "seq": next_seq,
                "kind": clean_kind,
                "actor": clean_actor,
                "payload_json": payload_json,
                "payload": json.loads(payload_json, parse_constant=_reject_non_finite),
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "created_at": ts,
            }

        if conn is not None:
            return _do(conn)
        with self.db.transaction() as own_conn:
            return _do(own_conn)

    def verify_chain(
        self,
        *,
        expected_head_hash: str | None = None,
        expected_count: int | None = None,
    ) -> dict[str, Any]:
        """Verify full SHA-256 chain integrity, contiguous ``seq``, and finite JSON payloads."""
        rows = self.db.query_all(
            "SELECT seq, kind, actor, payload_json, prev_hash, entry_hash, created_at FROM evidence_ledger ORDER BY seq ASC"
        )
        errors: list[str] = []
        broken_seq: int | None = None
        expected_prev = GENESIS_HASH
        expected_seq = 1
        head_hash = GENESIS_HASH

        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                msg = f"sequence_gap: expected seq={expected_seq}, got seq={seq}"
                errors.append(msg)
                if broken_seq is None:
                    broken_seq = seq
                expected_seq = seq

            if str(row["prev_hash"]) != expected_prev:
                errors.append(f"prev_hash_mismatch at seq={seq}")
                if broken_seq is None:
                    broken_seq = seq

            payload_json = str(row["payload_json"])
            try:
                json.loads(payload_json, parse_constant=_reject_non_finite)
            except (ValueError, json.JSONDecodeError) as exc:
                errors.append(f"invalid_payload_json at seq={seq}: {exc}")
                if broken_seq is None:
                    broken_seq = seq

            recomputed = _compute_entry_hash(
                seq,
                str(row["prev_hash"]),
                str(row["kind"]),
                str(row["actor"]),
                float(row["created_at"]),
                payload_json,
            )
            stored_hash = str(row["entry_hash"])
            if recomputed != stored_hash:
                errors.append(f"entry_hash_mismatch at seq={seq}")
                if broken_seq is None:
                    broken_seq = seq

            expected_prev = stored_hash
            head_hash = stored_hash
            expected_seq += 1

        if expected_count is not None and len(rows) != int(expected_count):
            errors.append(f"count_mismatch: expected {expected_count}, got {len(rows)}")
        if expected_head_hash is not None and head_hash != expected_head_hash:
            errors.append(f"head_hash_mismatch: expected {expected_head_hash}, got {head_hash}")

        valid = len(errors) == 0
        return {
            "valid": valid,
            "count": len(rows),
            "head_hash": head_hash,
            "broken_seq": broken_seq,
            "reason": "ok" if valid else errors[0],
            "errors": errors,
        }

    def head(self) -> dict[str, Any] | None:
        """Return the latest ledger entry, or ``None`` if empty."""
        row = self.db.query_one("SELECT * FROM evidence_ledger ORDER BY seq DESC LIMIT 1")
        return self._row_to_entry(row) if row is not None else None

    def entries(self, *, kind: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        """List ledger entries in ascending ``seq`` order (optionally filtered by ``kind``)."""
        lim = max(1, min(int(limit), 5000))
        if kind is not None:
            rows = self.db.query_all(
                "SELECT * FROM evidence_ledger WHERE kind = ? ORDER BY seq ASC LIMIT ?",
                (kind, lim),
            )
        else:
            rows = self.db.query_all(
                "SELECT * FROM evidence_ledger ORDER BY seq ASC LIMIT ?",
                (lim,),
            )
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["payload"] = json.loads(item["payload_json"], parse_constant=_reject_non_finite)
            except (ValueError, json.JSONDecodeError):
                item["payload"] = None
            out.append(item)
        return out

    def export_jsonl(self) -> str:
        """Export the entire ledger in ascending ``seq`` order as deterministic JSONL."""
        rows = self.db.query_all(
            "SELECT seq, kind, actor, payload_json, prev_hash, entry_hash, created_at FROM evidence_ledger ORDER BY seq ASC"
        )
        lines: list[str] = []
        for row in rows:
            obj: dict[str, Any] = {
                "seq": int(row["seq"]),
                "kind": str(row["kind"]),
                "actor": str(row["actor"]),
                "payload": json.loads(row["payload_json"], parse_constant=_reject_non_finite),
                "prev_hash": str(row["prev_hash"]),
                "entry_hash": str(row["entry_hash"]),
                "created_at": float(row["created_at"]),
            }
            lines.append(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False))
        return "\n".join(lines) + ("\n" if lines else "")
