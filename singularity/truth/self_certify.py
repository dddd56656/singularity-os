"""Dogfooding self-certification engine stamping a cryptographic Proof Certificate.

Inspects a live ``singularity-os`` run snapshot across 9 independent dimensions:
1. ``incident_diagnoses`` — action allowlist, confidence bounds ``[0, 1]``, injection flags
2. ``citations`` — verbatim quote existence inside cited source chunks
3. ``postmortem_md`` — UTF-8, code-fence balance, TODO/placeholder hygiene, PII scan
4. ``pptx_integrity`` — stdlib OpenXML ZIP/XML + ``.rels`` target resolution & slide count
5. ``scd2_audit`` — zero overlaps, multi-current, gaps, invalid bounds, open mismatches
6. ``saga_audit`` — zero oversells + optional stock conservation check
7. ``pii_leak_audit`` — reported leak count == 0 AND live ``PIIScrubber`` scan of snapshot text
8. ``rag_bench`` — metric range bounds & baseline regression delta checks
9. ``hash_ledger`` — ``singularity.kernel.ledger.EvidenceLedger`` full SHA-256 chain check

Stamps the final certificate digest onto the ``EvidenceLedger`` (when attached) and
returns a ``SelfCertificate`` with verdict ``VERIFIED | WARN | BLOCKED`` and exact
``ledger_head_hash``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import io
import json
import math
import posixpath
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET
import zipfile

from singularity.kernel.db import SingularityDB
from singularity.kernel.ledger import EvidenceLedger, GENESIS_HASH
from singularity.kernel.pii_guard import PIIScrubber
from singularity.kernel.scd2 import audit_scd2_table, OPEN_END_TS

from .gates import (
    Finding,
    GateResult,
    _make_gate_result,
    _status_from_findings,
    audit_claim_vs_code,
    audit_doc_integrity,
    audit_metric_honesty,
    check_citation_grounding,
    scan_secrets_pii,
    sha256_digest,
    utc_now_iso,
)

# Canonical remediation allowlist aligned with singularity.twin.engine.
DEFAULT_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "REROUTE_ASTAR",
        "RETURN_HOME",
        "THROTTLE_SAFE_MODE",
        "TRIP_BREAKER_AND_QUEUE",
        "REDACT_AND_QUARANTINE",
        "BLOCK_INJECTION",
        "RUN_SAGA_AUDIT",
        "ESCALATE_ORDER",
        "HOLD_AND_ESCALATE",
        "NO_OP",
    }
)


@dataclass
class SelfCertificate:
    """Cryptographic self-certification Proof Certificate for a ``singularity-os`` run."""

    run_id: str
    verdict: str  # "VERIFIED" | "WARN" | "BLOCKED"
    certificate_sha256: str
    ledger_head_hash: str
    ledger_valid: bool
    checks: list[GateResult]
    summary: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def get_check(self, name: str) -> GateResult:
        for c in self.checks:
            if c.gate == name:
                return c
        raise KeyError(f"Self-cert check {name!r} not found")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "run_id": self.run_id,
            "verdict": self.verdict,
            "certificate_sha256": self.certificate_sha256,
            "ledger_head_hash": self.ledger_head_hash,
            "ledger_valid": self.ledger_valid,
            "created_at": self.created_at,
            "summary": dict(self.summary),
            "checks": [c.to_dict() for c in self.checks],
            "gates": [c.to_dict() for c in self.checks],
        }


def validate_pptx_archive(source: str | Path | bytes | bytearray) -> dict[str, Any]:
    """Validate an OpenXML ``.pptx`` archive strictly using stdlib ``zipfile`` + ``ET``."""
    errors: list[str] = []
    slide_count = 0
    rels_checked = 0
    xml_checked = 0

    try:
        zf_cm = (
            zipfile.ZipFile(io.BytesIO(bytes(source)), "r")
            if isinstance(source, (bytes, bytearray))
            else zipfile.ZipFile(Path(source), "r")
        )
    except (OSError, zipfile.BadZipFile) as exc:
        return {"valid": False, "slide_count": 0, "xml_checked": 0, "rels_checked": 0, "errors": [f"bad_zip: {exc}"]}

    with zf_cm as zf:
        names = set(zf.namelist())
        for req in ("[Content_Types].xml", "_rels/.rels", "ppt/presentation.xml"):
            if req not in names:
                errors.append(f"missing_required_part: {req}")

        bad_member = zf.testzip()
        if bad_member is not None:
            errors.append(f"crc_error: {bad_member}")

        for name in sorted(names):
            if name.endswith("/"):
                continue
            if name.endswith((".xml", ".rels")):
                xml_checked += 1
                try:
                    root = ET.fromstring(zf.read(name))
                except ET.ParseError as exc:
                    errors.append(f"xml_parse_error in {name}: {exc}")
                    continue

                if name.endswith(".rels"):
                    base_dir = posixpath.dirname(posixpath.dirname(name)) if "/_rels/" in name else ""
                    for rel in root:
                        if not rel.tag.endswith("Relationship"):
                            continue
                        mode = str(rel.attrib.get("TargetMode", "")).strip()
                        if mode.lower() == "external":
                            continue
                        target = str(rel.attrib.get("Target", "")).strip()
                        if not target:
                            errors.append(f"empty_rel_target in {name}")
                            continue
                        rels_checked += 1
                        if target.startswith("/"):
                            resolved = posixpath.normpath(target.lstrip("/"))
                        else:
                            resolved = posixpath.normpath(posixpath.join(base_dir, target))
                        if resolved.startswith("../") or resolved not in names:
                            errors.append(f"broken_rel_target in {name}: {target} -> {resolved}")

        slides = sorted(n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml"))
        slide_count = len(slides)
        if slide_count < 1:
            errors.append("no_slides_found")

    return {
        "valid": len(errors) == 0,
        "slide_count": slide_count,
        "xml_checked": xml_checked,
        "rels_checked": rels_checked,
        "errors": errors,
    }


def _check_incidents(
    incidents: Sequence[Mapping[str, Any]],
    allowed_actions: frozenset[str],
) -> tuple[GateResult, list[dict[str, Any]]]:
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    collected_citations: list[dict[str, Any]] = []
    ok = 0

    for idx, inc in enumerate(incidents, start=1):
        iid = str(inc.get("incident_id") or f"inc-{idx:02d}")
        action = str(inc.get("recommended_action") or inc.get("action_type") or "")
        conf = inc.get("confidence")
        diagnosis = str(inc.get("diagnosis") or inc.get("scrubbed_detail") or "")
        injected = bool(inc.get("injection_detected", False) or inc.get("injected_detected", False))
        inc_findings: list[Finding] = []

        if not diagnosis.strip():
            inc_findings.append(Finding("incident_diagnoses", "BLOCK", "EMPTY_DIAGNOSIS", iid, None, "Incident diagnosis is empty"))
        if action and action not in allowed_actions:
            inc_findings.append(Finding("incident_diagnoses", "BLOCK", "DISALLOWED_ACTION", iid, None, f"Action '{action}' is outside allowlist"))
        if conf is not None:
            if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not math.isfinite(float(conf)) or not (0.0 <= float(conf) <= 1.0):
                inc_findings.append(Finding("incident_diagnoses", "BLOCK", "INVALID_CONFIDENCE", iid, None, f"Confidence {conf!r} outside [0, 1]"))
        if injected and str(inc.get("status", "")).upper() not in ("BLOCKED", "QUARANTINED", "MITIGATED", "REMEDIATED"):
            inc_findings.append(Finding("incident_diagnoses", "BLOCK", "UNCONTAINED_INJECTION", iid, None, f"Prompt injection flagged but incident status is {inc.get('status')!r}"))

        for c in list(inc.get("citations") or []):
            if isinstance(c, Mapping):
                collected_citations.append(dict(c))

        st = _status_from_findings(inc_findings)
        if st == "VERIFIED":
            ok += 1
        findings.extend(inc_findings)
        items.append({"id": iid, "action": action, "status": st, "reason": "; ".join(f.message for f in inc_findings) if inc_findings else "Diagnosis, action, and confidence verified", "evidence_sha256": sha256_digest(inc)})

    total = len(incidents)
    score = (ok / total) if total > 0 else 1.0
    res = _make_gate_result(
        "incident_diagnoses",
        score=score,
        metrics={"incidents_checked": total, "incidents_verified": ok},
        findings=findings,
        items=items,
    )
    res.title = "事件诊断与动作白名单核验"
    return res, collected_citations


def _check_pptx(snapshot: Mapping[str, Any]) -> GateResult:
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    info: dict[str, Any]
    if snapshot.get("pptx_bytes") is not None:
        info = validate_pptx_archive(snapshot["pptx_bytes"])
        target = "postmortem.pptx"
    elif snapshot.get("pptx_path"):
        target = str(snapshot["pptx_path"])
        info = validate_pptx_archive(target)
    elif isinstance(snapshot.get("pptx_integrity"), Mapping):
        info = dict(snapshot["pptx_integrity"])
        target = "postmortem.pptx"
    else:
        res = _make_gate_result(
            "pptx_integrity",
            score=1.0,
            metrics={"checked": False},
            findings=[Finding("pptx_integrity", "WARN", "PPTX_NOT_PROVIDED", "postmortem.pptx", None, "No .pptx artifact supplied in snapshot")],
            items=[{"id": "postmortem.pptx", "status": "WARN", "reason": "Not provided"}],
        )
        res.title = "OpenXML PPTX 完整性核验"
        return res

    is_valid = bool(info.get("valid", False))
    slides = int(info.get("slide_count", 0) or 0)
    errs = [str(e) for e in (info.get("errors") or [])]
    if not is_valid or slides < 1 or errs:
        for e in (errs or ["invalid_pptx_archive"]):
            findings.append(Finding("pptx_integrity", "BLOCK", "PPTX_CORRUPT", target, None, e, sha256_digest(info)))
        items.append({"id": target, "status": "BLOCKED", "slide_count": slides, "reason": "; ".join(errs) or "Invalid PPTX", "evidence_sha256": sha256_digest(info)})
        score = 0.0
    else:
        items.append({"id": target, "status": "VERIFIED", "slide_count": slides, "reason": f"Valid OpenXML archive ({slides} slide(s))", "evidence_sha256": sha256_digest(info)})
        score = 1.0

    res = _make_gate_result(
        "pptx_integrity",
        score=score,
        metrics={"valid": is_valid, "slide_count": slides, "errors": errs},
        findings=findings,
        items=items,
    )
    res.title = "OpenXML PPTX 完整性核验"
    return res


def _normalize_scd2_report(raw: Any) -> dict[str, Any]:
    if hasattr(raw, "to_dict"):
        d = dict(raw.to_dict())
    elif isinstance(raw, Mapping):
        d = dict(raw)
    else:
        return {"ok": False, "overlaps": 1}
    overlaps = int(d.get("overlapping_intervals", d.get("overlaps", 0)) or 0)
    multi = int(d.get("multiple_current_keys", d.get("multi_current", 0)) or 0)
    gaps = int(d.get("history_gaps", d.get("gaps", 0)) or 0)
    inv = int(d.get("invalid_intervals", d.get("invalid_bounds", 0)) or 0)
    mism = int(d.get("open_flag_mismatches", d.get("open_mismatches", 0)) or 0)
    flag = d.get("is_valid", d.get("ok"))
    ok = (bool(flag) if flag is not None else True) and (overlaps == 0 and multi == 0 and gaps == 0 and inv == 0 and mism == 0)
    return {
        "table": str(d.get("table", "scd2")),
        "ok": ok,
        "overlaps": overlaps,
        "multi_current": multi,
        "gaps": gaps,
        "invalid_bounds": inv,
        "open_mismatches": mism,
    }


def _check_scd2(snapshot: Mapping[str, Any], db: SingularityDB | None) -> GateResult:
    raw = snapshot.get("scd2_audit")
    reports: list[dict[str, Any]] = []
    if raw is not None:
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
            reports = [_normalize_scd2_report(r) for r in raw]
        else:
            reports = [_normalize_scd2_report(raw)]
    elif db is not None:
        for tbl in ("dim_entity_scd2", "dim_truck_scd2", "dim_shipment_scd2"):
            rep = audit_scd2_table(db, tbl, "entity_key", OPEN_END_TS)
            reports.append(_normalize_scd2_report(rep))
    else:
        res = _make_gate_result(
            "scd2_audit",
            score=1.0,
            metrics={"checked": False},
            findings=[Finding("scd2_audit", "WARN", "SCD2_NOT_PROVIDED", "scd2", None, "No SCD2 audit supplied")],
            items=[{"id": "scd2", "status": "WARN", "reason": "Not provided"}],
        )
        res.title = "SCD2 拉链表区间完整性"
        return res

    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    ok_cnt = 0
    for r in reports:
        tbl = r["table"]
        if r["ok"]:
            ok_cnt += 1
            items.append({"id": tbl, "status": "VERIFIED", "reason": "0 overlaps / multi-current / gaps / invalid bounds", "evidence_sha256": sha256_digest(r)})
        else:
            msg = (
                f"SCD2 violation in {tbl}: overlaps={r['overlaps']}, multi_current={r['multi_current']}, "
                f"gaps={r['gaps']}, invalid_bounds={r['invalid_bounds']}, open_mismatches={r['open_mismatches']}"
            )
            findings.append(Finding("scd2_audit", "BLOCK", "SCD2_INVARIANT_VIOLATION", tbl, None, msg, sha256_digest(r)))
            items.append({"id": tbl, "status": "BLOCKED", "reason": msg, "evidence_sha256": sha256_digest(r)})

    score = (ok_cnt / len(reports)) if reports else 1.0
    res = _make_gate_result(
        "scd2_audit",
        score=score,
        metrics={"tables_checked": len(reports), "tables_ok": ok_cnt, "reports": reports},
        findings=findings,
        items=items,
    )
    res.title = "SCD2 拉链表区间完整性"
    return res


def _check_saga(snapshot: Mapping[str, Any]) -> GateResult:
    saga = snapshot.get("saga_audit")
    if not isinstance(saga, Mapping):
        res = _make_gate_result(
            "saga_audit",
            score=1.0,
            metrics={"checked": False},
            findings=[Finding("saga_audit", "WARN", "SAGA_NOT_PROVIDED", "saga", None, "No Saga oversell audit supplied")],
            items=[{"id": "saga", "status": "WARN", "reason": "Not provided"}],
        )
        res.title = "Saga 并发零超卖与库存守恒"
        return res

    oversell = int(saga.get("oversell_count", 0) or 0)
    findings: list[Finding] = []
    ev_sha = sha256_digest(dict(saga))
    if oversell != 0:
        findings.append(Finding("saga_audit", "BLOCK", "SAGA_OVERSELL", "inventory", None, f"Detected {oversell} oversold unit(s)", ev_sha))

    if all(k in saga for k in ("initial_stock", "confirmed_orders", "remaining_stock")):
        init_s = int(saga["initial_stock"])
        conf_s = int(saga["confirmed_orders"])
        rem_s = int(saga["remaining_stock"])
        if rem_s < 0 or (conf_s + rem_s != init_s):
            findings.append(
                Finding(
                    "saga_audit",
                    "BLOCK",
                    "INVENTORY_CONSERVATION_BROKEN",
                    "inventory",
                    None,
                    f"Stock conservation violated: confirmed({conf_s}) + remaining({rem_s}) != initial({init_s})",
                    ev_sha,
                )
            )

    st = _status_from_findings(findings)
    res = _make_gate_result(
        "saga_audit",
        score=1.0 if st == "VERIFIED" else 0.0,
        metrics={"oversell_count": oversell, **{k: v for k, v in saga.items() if k != "oversell_count"}},
        findings=findings,
        items=[{"id": "saga_inventory", "status": st, "reason": "; ".join(f.message for f in findings) if findings else "Zero oversells & inventory conserved", "evidence_sha256": ev_sha}],
    )
    res.title = "Saga 并发零超卖与库存守恒"
    return res


def _check_ledger(ledger: EvidenceLedger | None, snapshot: Mapping[str, Any]) -> tuple[GateResult, bool, str]:
    if ledger is not None:
        detail = ledger.verify_chain()
    elif isinstance(snapshot.get("ledger_verify"), Mapping):
        detail = dict(snapshot["ledger_verify"])
    else:
        detail = {"valid": True, "count": 0, "head_hash": GENESIS_HASH, "broken_seq": None, "reason": "no_ledger_supplied", "errors": []}

    valid = bool(detail.get("valid", False))
    head_hash = str(detail.get("head_hash") or GENESIS_HASH)
    findings: list[Finding] = []
    if not valid:
        findings.append(
            Finding(
                "hash_ledger",
                "BLOCK",
                "LEDGER_CHAIN_BROKEN",
                f"seq={detail.get('broken_seq')}",
                None,
                str(detail.get("reason") or "Evidence ledger SHA-256 chain broken"),
                sha256_digest(detail),
            )
        )
    res = _make_gate_result(
        "hash_ledger",
        score=1.0 if valid else 0.0,
        metrics={"valid": valid, "count": int(detail.get("count", 0) or 0), "head_hash": head_hash, "broken_seq": detail.get("broken_seq")},
        findings=findings,
        items=[{"id": "evidence_ledger", "status": "VERIFIED" if valid else "BLOCKED", "reason": str(detail.get("reason", "ok")), "evidence_sha256": head_hash}],
    )
    res.title = "SHA-256 哈希链账本校验"
    return res, valid, head_hash


def self_certify_snapshot(
    snapshot: Mapping[str, Any],
    *,
    db: SingularityDB | None = None,
    ledger: EvidenceLedger | None = None,
    scrubber: PIIScrubber | None = None,
    allowed_actions: frozenset[str] = DEFAULT_ALLOWED_ACTIONS,
    stamp_ledger: bool = True,
) -> SelfCertificate:
    """Inspect a live ``singularity-os`` run snapshot and stamp a Proof Certificate."""
    run_id = str(snapshot.get("run_id") or "singularity-live-run")
    active_scrubber = scrubber or PIIScrubber()
    active_ledger = ledger if ledger is not None else (EvidenceLedger(db) if db is not None else None)

    # 1. Incident diagnoses
    incidents = list(snapshot.get("incidents") or [])
    c_inc, inc_citations = _check_incidents(incidents, allowed_actions)

    # 2. Citation grounding (explicit citations + citations embedded inside incidents)
    all_citations = list(snapshot.get("citations") or []) + inc_citations
    source_chunks = snapshot.get("source_chunks") or snapshot.get("sources") or {}
    c_cit = check_citation_grounding(all_citations, source_chunks)

    # 3. Postmortem Markdown doc integrity (+ optional claim_vs_code if evidence supplied)
    pm_md = str(snapshot.get("postmortem_md") or "")
    pm_docs = [{"label": "postmortem.md", "content": pm_md}] if pm_md else []
    c_doc = audit_doc_integrity(pm_docs, bundle_root=None)
    if snapshot.get("metric_claims") and snapshot.get("evidence_json"):
        c_cvc = audit_claim_vs_code(
            readme_texts=[{"name": "postmortem.md", "content": pm_md}],
            artifact_data=snapshot["evidence_json"],
            metric_claims=list(snapshot["metric_claims"]),
            bundle_root=None,
            check_paths_on_disk=False,
        )
        c_doc.findings.extend(c_cvc.findings)
        c_doc.items.extend(c_cvc.items)
        c_doc.status = _status_from_findings(c_doc.findings)
        c_doc.score = round((c_doc.score + c_cvc.score) / 2.0, 4)

    # 4. PPTX OpenXML archive integrity
    c_pptx = _check_pptx(snapshot)

    # 5. SCD2 audit
    c_scd2 = _check_scd2(snapshot, db)

    # 6. Saga oversell & conservation audit
    c_saga = _check_saga(snapshot)

    # 7. PII leak count + live scan of postmortem & incident diagnoses via kernel PIIScrubber
    scan_targets: list[dict[str, str]] = []
    if pm_md:
        scan_targets.append({"name": "postmortem.md", "content": pm_md})
    for idx, inc in enumerate(incidents, start=1):
        diag = str(inc.get("diagnosis") or inc.get("scrubbed_detail") or "")
        if diag:
            scan_targets.append({"name": f"incident:{inc.get('incident_id', idx)}", "content": diag})
    c_pii = scan_secrets_pii(scan_targets, bundle_root=None, scrubber=active_scrubber)
    pii_meta = snapshot.get("pii_audit")
    if isinstance(pii_meta, Mapping) and int(pii_meta.get("leak_count", 0) or 0) > 0:
        reported_leaks = int(pii_meta["leak_count"])
        c_pii.findings.append(
            Finding(
                "secret_pii_scan",
                "BLOCK",
                "REPORTED_PII_LEAK",
                "pii_audit",
                None,
                f"Snapshot reports {reported_leaks} unredacted PII leak(s)",
                sha256_digest(dict(pii_meta)),
            )
        )
        c_pii.status = "BLOCKED"
        c_pii.score = 0.0
        c_pii.metrics["reported_leak_count"] = reported_leaks

    # 8. RAG bench metric honesty
    rag_spec = snapshot.get("rag_bench")
    if isinstance(rag_spec, Mapping):
        if "candidate_metrics" not in rag_spec:
            rag_spec = {"candidate_metrics": dict(rag_spec)}
        c_rag = audit_metric_honesty(rag_spec)
    else:
        c_rag = _make_gate_result(
            "metric_honesty",
            score=1.0,
            metrics={"checked": False},
            findings=[Finding("metric_honesty", "WARN", "RAG_BENCH_NOT_PROVIDED", "rag_bench", None, "No RAG benchmark metrics supplied")],
            items=[{"id": "rag_bench", "status": "WARN", "reason": "Not provided"}],
        )
    c_rag.title = "RAG 基准指标真实性与防退化"

    # 9. EvidenceLedger hash-chain verification (checked BEFORE stamping certificate)
    c_ledger, ledger_ok, head_hash = _check_ledger(active_ledger, snapshot)

    checks = [c_inc, c_cit, c_doc, c_pptx, c_scd2, c_saga, c_pii, c_rag, c_ledger]
    verified_cnt = sum(1 for c in checks if c.status == "VERIFIED")
    warn_cnt = sum(1 for c in checks if c.status == "WARN")
    blocked_cnt = sum(1 for c in checks if c.status == "BLOCKED")
    if blocked_cnt > 0 or not ledger_ok:
        verdict = "BLOCKED"
    elif warn_cnt > 0:
        verdict = "WARN"
    else:
        verdict = "VERIFIED"

    summary = {
        "checks_total": len(checks),
        "checks_verified": verified_cnt,
        "checks_warn": warn_cnt,
        "checks_blocked": blocked_cnt,
        "block_findings": sum(c.block_count for c in checks),
        "warn_findings": sum(c.warn_count for c in checks),
        "avg_score": round(sum(c.score for c in checks) / len(checks), 4) if checks else 1.0,
    }
    cert_sha = sha256_digest(
        {
            "run_id": run_id,
            "verdict": verdict,
            "pre_stamp_ledger_head": head_hash,
            "checks": [(c.gate, c.status, c.score, c.evidence_sha256) for c in checks],
        }
    )

    if active_ledger is not None and stamp_ledger and ledger_ok:
        stamped = active_ledger.append(
            "truth.self_certificate",
            {
                "run_id": run_id,
                "verdict": verdict,
                "certificate_sha256": cert_sha,
                "summary": summary,
            },
            actor="singularity.truth.self_certify",
        )
        head_hash = str(stamped["entry_hash"])
        ledger_ok = bool(active_ledger.verify_chain()["valid"])

    return SelfCertificate(
        run_id=run_id,
        verdict=verdict,
        certificate_sha256=cert_sha,
        ledger_head_hash=head_hash,
        ledger_valid=ledger_ok,
        checks=checks,
        summary=summary,
    )


def render_self_certificate_md(cert: SelfCertificate) -> str:
    """Render a cryptographic self-certification Proof Certificate in Markdown."""
    s = cert.summary
    chain = "INTACT" if cert.ledger_valid else "BROKEN"
    lines = [
        f"# Singularity OS 自证密码学证书 — `{cert.verdict}`",
        "",
        f"> **Run ID**: `{cert.run_id}` ｜ **通过项**: `{s['checks_verified']}/{s['checks_total']}` ｜ "
        f"**阻断**: `{s['block_findings']}` ｜ **告警**: `{s['warn_findings']}`",
        "",
        "| 锚点 | 值 |",
        "| :--- | :--- |",
        f"| Certificate SHA-256 | `{cert.certificate_sha256}` |",
        f"| Ledger Head SHA-256 | `{cert.ledger_head_hash}` |",
        f"| Hash-Chain 状态 | `{chain}` |",
        f"| 签发时间 (UTC) | `{cert.created_at}` |",
        "",
        "| 检查项 | 说明 | 状态 | 得分 | 阻断 / 警告 | SHA-256 |",
        "| :--- | :--- | :---: | ---: | :---: | :--- |",
    ]
    for c in cert.checks:
        lines.append(
            f"| `{c.gate}` | {c.title} | `{c.status}` | {c.score:.1%} | "
            f"{c.block_count} / {c.warn_count} | `{c.evidence_sha256[:12]}` |"
        )
    lines.append("")
    return "\n".join(lines)
