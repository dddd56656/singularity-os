"""Six unified anti-hallucination and honesty gates backed by ``singularity.kernel``.

Reuses:
- ``singularity.kernel.pii_guard.PIIScrubber`` (zero duplicated secret/PII regexes)
- ``singularity.kernel.ledger.EvidenceLedger`` (SHA-256 hash-chained audit ledger)
- ``singularity.kernel.db.SingularityDB`` (in-memory ledger substrate when none is supplied)

Gates (``GATE_ORDER``):
1. ``doc_integrity`` — sequential ``1..N`` pages, indented & blockquote-nested code fences,
   UTF-8/NUL/replacement char, TODO/FIXME/TBD/PLACEHOLDER, broken links, raw->MD recall
2. ``citation_grounding`` — verbatim quote existence inside cited source chunk
3. ``secret_pii_scan`` — delegates 100% to ``singularity.kernel.pii_guard.PIIScrubber``
4. ``metric_honesty`` — RecSys leakage traps, impossible bounds (``>1``, ``<0``, NaN/Inf),
   baseline regression delta gates across LLM/RAG/RecSys/Robotics + trajectory sanity
5. ``claim_vs_code`` — cross-checks README/postmortem quantitative claims vs JSON artifacts
   & disk paths (plus auto-detection of unbacked ``%``, ``X/Y``, ``0 errors`` claims)
6. ``diff_bloat`` — silent truncation, dropped headings, low similarity, and bloat across versions
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from difflib import SequenceMatcher
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any
from urllib.parse import unquote, urlparse

from singularity.kernel.db import SingularityDB
from singularity.kernel.ledger import EvidenceLedger, GENESIS_HASH
from singularity.kernel.pii_guard import PIIScrubber

from .fixtures import honest_bundle, poisoned_slop_bundle

try:
    from pypdf import PdfReader  # type: ignore[import-not-found]

    HAS_PYPDF = True
except ImportError:
    PdfReader = None  # type: ignore[assignment]
    HAS_PYPDF = False

GATE_ORDER: tuple[str, ...] = (
    "doc_integrity",
    "citation_grounding",
    "secret_pii_scan",
    "metric_honesty",
    "claim_vs_code",
    "diff_bloat",
)

GATE_TITLES: dict[str, str] = {
    "doc_integrity": "文档完整性与召回审计",
    "citation_grounding": "引用逐字锚定核验",
    "secret_pii_scan": "密钥与 PII 泄露拦截",
    "metric_honesty": "指标真实性与防泄漏审计",
    "claim_vs_code": "宣称指标与制品一致性",
    "diff_bloat": "静默截断与差异膨胀检测",
}

_BADGE_MAP: dict[str, str] = {
    "VERIFIED": "VERIFIED",
    "WARN": "WARN",
    "BLOCKED": "BLOCKED",
}


def utc_now_iso() -> str:
    """Return compact UTC ISO-8601 timestamp."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sanitize_for_json(obj: Any) -> Any:
    if isinstance(obj, float) and not math.isfinite(obj):
        if math.isnan(obj):
            return "__NON_FINITE__:NaN"
        return "__NON_FINITE__:Infinity" if obj > 0 else "__NON_FINITE__:-Infinity"
    if isinstance(obj, Mapping):
        return {str(k): _sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_json(v) for v in obj]
    return obj


def sha256_digest(data: Any) -> str:
    """Compute canonical SHA-256 hex digest over bytes, str, or JSON-serializable object."""
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = json.dumps(
            _sanitize_for_json(data),
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Compute SHA-256 hex digest of a file's raw bytes."""
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class Finding:
    """Single actionable finding emitted by one of the six gates."""

    gate: str
    severity: str  # "BLOCK" | "WARN" | "INFO"
    code: str
    target: str
    line: int | None
    message: str
    evidence_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GateResult:
    """Outcome of running a single anti-hallucination gate."""

    gate: str
    title: str
    status: str  # "VERIFIED" | "WARN" | "BLOCKED"
    score: float
    metrics: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    items: list[dict[str, Any]] = field(default_factory=list)
    evidence_sha256: str = ""

    @property
    def block_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "BLOCK")

    @property
    def warn_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "WARN")

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "title": self.title,
            "status": self.status,
            "score": round(float(self.score), 4),
            "block_count": self.block_count,
            "warn_count": self.warn_count,
            "metrics": dict(self.metrics),
            "findings": [f.to_dict() for f in self.findings],
            "items": list(self.items),
            "evidence_sha256": self.evidence_sha256,
        }


@dataclass
class BundleReport:
    """Complete verification report across all six gates and ``EvidenceLedger``."""

    bundle_name: str
    manifest_path: str
    manifest_sha256: str
    verdict: str  # "VERIFIED" | "WARN" | "BLOCKED"
    exit_code: int
    gates: list[GateResult]
    ledger_valid: bool
    ledger_head_hash: str
    ledger_entries: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def get_gate(self, name: str) -> GateResult:
        for g in self.gates:
            if g.gate == name:
                return g
        raise KeyError(f"Gate {name!r} not found in BundleReport")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "bundle_name": self.bundle_name,
            "manifest_path": self.manifest_path,
            "manifest_sha256": self.manifest_sha256,
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "ledger_valid": self.ledger_valid,
            "ledger_head_hash": self.ledger_head_hash,
            "ledger_entries_count": len(self.ledger_entries),
            "created_at": self.created_at,
            "summary": dict(self.summary),
            "gates": [g.to_dict() for g in self.gates],
            "ledger_entries": [
                {k: v for k, v in e.items() if k != "payload_json"} for e in self.ledger_entries
            ],
        }


def _status_from_findings(findings: Sequence[Finding]) -> str:
    if any(f.severity == "BLOCK" for f in findings):
        return "BLOCKED"
    if any(f.severity == "WARN" for f in findings):
        return "WARN"
    return "VERIFIED"


def _make_gate_result(
    gate: str,
    *,
    score: float,
    metrics: dict[str, Any],
    findings: list[Finding],
    items: list[dict[str, Any]],
) -> GateResult:
    status = _status_from_findings(findings)
    clamped = max(0.0, min(1.0, float(score)))
    digest = sha256_digest(
        {
            "gate": gate,
            "status": status,
            "score": round(clamped, 4),
            "metrics": metrics,
            "findings": [f.to_dict() for f in findings],
            "items": items,
        }
    )
    return GateResult(
        gate=gate,
        title=GATE_TITLES.get(gate, gate),
        status=status,
        score=round(clamped, 4),
        metrics=metrics,
        findings=findings,
        items=items,
        evidence_sha256=digest,
    )


def resolve_inside_bundle(bundle_root: Path, rel_path: str) -> Path:
    """Resolve *rel_path* strictly inside *bundle_root* to block path traversal."""
    root = bundle_root.resolve()
    candidate = Path(rel_path)
    if candidate.is_absolute():
        raise ValueError(f"Absolute paths are not permitted inside bundle: {rel_path}")
    resolved = (root / candidate).resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"Path escapes bundle root: {rel_path}")
    return resolved


# ---------------------------------------------------------------------------
# Gate 1: doc_integrity
# ---------------------------------------------------------------------------

_FENCE_RE = re.compile(r"^((?: {0,3}> ?)*)( *)(\x60{3,}|~{3,})(.*)$")
_PAGE_HEADING_RE = re.compile(
    r"^##\s+(?:第\s*(\d+)\s*页|Page\s+(\d+))(?:\s*$|[\s（(：:—\-·【\[])",
    re.IGNORECASE,
)
_MD_LINK_RE = re.compile(
    r"(!?)\[([^\]]*)\]\((<[^>]+>|[^()\s]+(?:\([^()]*\)[^()\s]*)*)(?:\s+\"[^\"]*\")?\)"
)
_HTML_IMG_RE = re.compile(r"""<img\s+[^>]*src=["']([^"']+)["']""", re.IGNORECASE)
_INLINE_CODE_RE = re.compile(r"(`+)(.+?)\1")
_PLACEHOLDER_RE = re.compile(r"\b(TODO|FIXME|TBD|PLACEHOLDER)\b")
_RAW_PAGE_MARKER_RE = re.compile(r"^===\s*(?:PAGE|第)\s*(\d+)\s*(?:PAGE|页)?\s*===\s*$", re.IGNORECASE)


def _strip_inline_code(line: str) -> str:
    return _INLINE_CODE_RE.sub("", line)


def scan_lines_with_fence_state(
    lines: Sequence[str],
) -> tuple[list[tuple[int, str, bool]], list[tuple[int, str]], int]:
    """Track CommonMark code fences including indented and blockquote-nested fences."""
    annotated: list[tuple[int, str, bool]] = []
    open_state: dict[int, tuple[str, int, int, str]] = {}
    total_fence_lines = 0
    unclosed: list[tuple[int, str]] = []

    for lineno, line in enumerate(lines, start=1):
        cur_depth = 0
        tmp = line
        while True:
            mbq = re.match(r"^ {0,3}>", tmp)
            if mbq:
                cur_depth += 1
                tmp = tmp[mbq.end() :]
            else:
                break

        for d in sorted(list(open_state.keys())):
            if d > cur_depth:
                _, _, oln, omk = open_state.pop(d)
                unclosed.append((oln, f"{'>' * d} {omk}"))

        m = _FENCE_RE.match(line)
        if m:
            bq_prefix, _spaces, marker, info = m.groups()
            depth = bq_prefix.count(">")
            st = open_state.get(depth)
            if st is None:
                if any(d < depth for d in open_state):
                    annotated.append((lineno, line, True))
                    continue
                if not (marker[0] == "`" and "`" in info):
                    open_state[depth] = (marker[0], len(marker), lineno, marker)
                    total_fence_lines += 1
                    annotated.append((lineno, line, True))
                    continue
            else:
                open_char, open_len, _, _ = st
                if marker[0] == open_char and len(marker) >= open_len and info.strip() == "":
                    del open_state[depth]
                    total_fence_lines += 1
                    annotated.append((lineno, line, True))
                    continue

        annotated.append((lineno, line, any(d <= cur_depth for d in open_state)))

    for d in sorted(open_state.keys()):
        _, _, oln, omk = open_state[d]
        prefix = f"{'>' * d} " if d > 0 else ""
        unclosed.append((oln, f"{prefix}{omk}"))

    return annotated, unclosed, total_fence_lines


def _normalize_compact(text: str) -> str:
    return re.sub(r"\s+", "", text.replace("\u00a0", " ")).lower()


def extract_content_tokens(text: str) -> set[str]:
    """Extract ASCII alphanumeric words (len>=2) and CJK character bigrams."""
    tokens: set[str] = set()
    for word in re.findall(r"[A-Za-z0-9_]{2,}", text.lower()):
        tokens.add(word)
    for run in re.findall(r"[\u4e00-\u9fff]+", text):
        if len(run) == 1:
            tokens.add(run)
        else:
            for idx in range(len(run) - 1):
                tokens.add(run[idx : idx + 2])
    return tokens


def compute_token_recall(raw_text: str, md_text: str) -> tuple[float, int, int]:
    raw_tokens = extract_content_tokens(raw_text)
    if not raw_tokens:
        return 1.0, 0, 0
    md_compact = _normalize_compact(md_text)
    hits = sum(1 for tok in raw_tokens if tok in md_compact)
    return hits / len(raw_tokens), hits, len(raw_tokens)


def parse_raw_pages_text(raw_text: str) -> dict[int, str]:
    """Parse ``=== PAGE K ===`` delimited text (or treat entire text as page 1)."""
    pages: dict[int, list[str]] = {}
    current_page: int | None = None
    for line in raw_text.splitlines():
        m = _RAW_PAGE_MARKER_RE.match(line.strip())
        if m:
            current_page = int(m.group(1))
            pages[current_page] = []
        elif current_page is not None:
            pages[current_page].append(line)
    if not pages and raw_text.strip():
        return {1: raw_text}
    return {p: "\n".join(buf) for p, buf in pages.items()}


def _extract_pdf_pages(pdf_path: Path) -> dict[int, str]:
    if not HAS_PYPDF or PdfReader is None:
        raise RuntimeError("Optional dependency 'pypdf' is not installed for raw PDF extraction")
    reader = PdfReader(str(pdf_path))
    return {idx: (page.extract_text() or "") for idx, page in enumerate(reader.pages, start=1)}


def _extract_md_pages(
    annotated: Sequence[tuple[int, str, bool]],
) -> tuple[list[tuple[int, int]], dict[int, str]]:
    headings: list[tuple[int, int]] = []
    for lineno, line, in_fence in annotated:
        if in_fence:
            continue
        m = _PAGE_HEADING_RE.match(line)
        if m:
            headings.append((lineno, int(m.group(1) or m.group(2))))
    all_lines = [line for _, line, _ in annotated]
    sections: dict[int, str] = {}
    for idx, (lineno, page_num) in enumerate(headings):
        end_idx = headings[idx + 1][0] - 1 if idx + 1 < len(headings) else len(all_lines)
        body = "\n".join(all_lines[lineno - 1 : end_idx])
        sections[page_num] = (sections[page_num] + "\n" + body) if page_num in sections else body
    return headings, sections


def _resolve_doc_link(base_dir: Path, raw_target: str, bundle_root: Path | None) -> tuple[bool, Path | None, str]:
    target = raw_target.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    if not target or target.startswith("#"):
        return True, None, "anchor"
    lower = target.lower()
    if lower.startswith(("http://", "https://", "mailto:", "tel:", "data:")):
        return True, None, "external"
    if lower.startswith("file://"):
        parsed = urlparse(target)
        url_path = unquote(parsed.path)
        if re.match(r"^/[A-Za-z]:/", url_path):
            url_path = url_path[1:]
        p = Path(url_path)
        if bundle_root is not None:
            resolved = p.resolve()
            root = bundle_root.resolve()
            if resolved != root and root not in resolved.parents:
                return False, resolved, "escapes_bundle"
        return False, p, "file_uri"
    path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
    if not path_part:
        return True, None, "anchor"
    p = Path(path_part)
    resolved = (base_dir / p).resolve() if not p.is_absolute() else p.resolve()
    if bundle_root is not None:
        root = bundle_root.resolve()
        if resolved != root and root not in resolved.parents:
            return False, resolved, "escapes_bundle"
    return False, resolved, "relative"


def audit_doc_integrity(
    docs: Sequence[Mapping[str, Any]],
    *,
    bundle_root: Path | None = None,
    recall_warn_threshold: float = 0.60,
    recall_block_threshold: float = 0.40,
) -> GateResult:
    """Audit Markdown docs for UTF-8, code-fence balance, 1..N pages, TODOs, links, and recall."""
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    total_checks = 0
    passed_checks = 0
    all_recalls: list[float] = []
    total_pages_expected = 0
    total_pages_found = 0

    for doc in docs:
        label = str(doc.get("path") or doc.get("label") or "inline_doc.md")
        expected_pages = int(doc.get("expected_pages", 0) or 0)
        doc_path: Path | None = None
        text = ""

        if "content" in doc and doc["content"] is not None:
            text = str(doc["content"])
            raw_bytes = text.encode("utf-8")
        else:
            if bundle_root is None or not doc.get("path"):
                findings.append(Finding("doc_integrity", "BLOCK", "MISSING_DOC", label, None, "Document path or content required"))
                items.append({"id": label, "status": "BLOCKED", "reason": "Document missing", "evidence_sha256": sha256_digest(label)})
                continue
            try:
                doc_path = resolve_inside_bundle(bundle_root, str(doc["path"]))
            except ValueError as exc:
                findings.append(Finding("doc_integrity", "BLOCK", "PATH_TRAVERSAL", label, None, str(exc)))
                items.append({"id": label, "status": "BLOCKED", "reason": str(exc), "evidence_sha256": sha256_digest(label)})
                continue
            if not doc_path.is_file():
                findings.append(Finding("doc_integrity", "BLOCK", "MISSING_FILE", label, None, f"File not found: {label}"))
                items.append({"id": label, "status": "BLOCKED", "reason": "File not found", "evidence_sha256": sha256_digest(label)})
                continue
            raw_bytes = doc_path.read_bytes()

        doc_findings: list[Finding] = []
        doc_sha = sha256_digest(raw_bytes)
        total_checks += 1
        if len(raw_bytes) == 0:
            doc_findings.append(Finding("doc_integrity", "BLOCK", "EMPTY_FILE", label, None, "Document is 0 bytes", doc_sha))
        else:
            try:
                text = raw_bytes.decode("utf-8", errors="strict")
                passed_checks += 1
            except UnicodeDecodeError as exc:
                doc_findings.append(Finding("doc_integrity", "BLOCK", "INVALID_UTF8", label, None, str(exc), doc_sha))
                text = ""

        if "\ufffd" in text:
            doc_findings.append(Finding("doc_integrity", "BLOCK", "REPLACEMENT_CHAR", label, None, "Contains U+FFFD replacement char", doc_sha))
        if "\x00" in text:
            doc_findings.append(Finding("doc_integrity", "BLOCK", "NUL_CHAR", label, None, "Contains NUL (\\x00) byte", doc_sha))

        lines = text.splitlines()
        annotated, unclosed, fence_lines = scan_lines_with_fence_state(lines)
        total_checks += 1
        if unclosed:
            for ln, marker in unclosed:
                doc_findings.append(
                    Finding(
                        "doc_integrity",
                        "BLOCK",
                        "UNCLOSED_FENCE",
                        label,
                        ln,
                        f"Unclosed code fence '{marker}' opened at line {ln}",
                        doc_sha,
                    )
                )
        else:
            passed_checks += 1

        total_checks += 1
        ph_hits: list[tuple[int, str]] = []
        for lineno, line, in_fence in annotated:
            if in_fence:
                continue
            for m_ph in _PLACEHOLDER_RE.finditer(_strip_inline_code(line)):
                ph_hits.append((lineno, m_ph.group(1)))
        if ph_hits:
            doc_findings.append(
                Finding(
                    "doc_integrity",
                    "BLOCK",
                    "PLACEHOLDER_TOKEN",
                    label,
                    ph_hits[0][0],
                    f"Unresolved placeholder token(s): {ph_hits[:5]}",
                    doc_sha,
                )
            )
        else:
            passed_checks += 1

        base_dir = doc_path.parent if doc_path is not None else (bundle_root or Path.cwd())
        broken_links = 0
        if doc_path is not None:
            total_checks += 1
            for lineno, line, in_fence in annotated:
                if in_fence:
                    continue
                cleaned = _strip_inline_code(line)
                for m_link in _MD_LINK_RE.finditer(cleaned):
                    is_img = m_link.group(1) == "!"
                    target = m_link.group(3)
                    is_ext, resolved, kind = _resolve_doc_link(base_dir, target, bundle_root)
                    if is_ext or resolved is None:
                        continue
                    if kind == "escapes_bundle":
                        broken_links += 1
                        doc_findings.append(Finding("doc_integrity", "BLOCK", "LINK_OUTSIDE_BUNDLE", label, lineno, f"Link escapes bundle: {target}", doc_sha))
                    elif not resolved.exists():
                        broken_links += 1
                        code = "BROKEN_IMAGE" if is_img else "BROKEN_LINK"
                        doc_findings.append(Finding("doc_integrity", "BLOCK", code, label, lineno, f"Target missing ({kind}): {target}", doc_sha))
                for m_img in _HTML_IMG_RE.finditer(cleaned):
                    target = m_img.group(1)
                    is_ext, resolved, kind = _resolve_doc_link(base_dir, target, bundle_root)
                    if is_ext or resolved is None:
                        continue
                    if kind == "escapes_bundle" or not resolved.exists():
                        broken_links += 1
                        doc_findings.append(Finding("doc_integrity", "BLOCK", "BROKEN_IMAGE", label, lineno, f"HTML img missing: {target}", doc_sha))
            if broken_links == 0:
                passed_checks += 1

        headings, sections = _extract_md_pages(annotated)
        found_seq = [p for _, p in headings]
        if expected_pages > 0:
            total_checks += 1
            total_pages_expected += expected_pages
            total_pages_found += len(set(found_seq))
            expected_list = list(range(1, expected_pages + 1))
            seen: dict[int, int] = {}
            for p in found_seq:
                seen[p] = seen.get(p, 0) + 1
            dups = sorted(p for p, c in seen.items() if c > 1)
            missing = sorted(set(expected_list) - set(found_seq))
            out_of_range = sorted(p for p in set(found_seq) if p < 1 or p > expected_pages)
            in_order = found_seq == expected_list
            if missing:
                doc_findings.append(Finding("doc_integrity", "BLOCK", "MISSING_PAGES", label, None, f"Missing page(s): {missing}", doc_sha))
            if dups:
                doc_findings.append(Finding("doc_integrity", "BLOCK", "DUPLICATE_PAGES", label, None, f"Duplicate page(s): {dups}", doc_sha))
            if out_of_range:
                doc_findings.append(Finding("doc_integrity", "BLOCK", "OUT_OF_RANGE_PAGES", label, None, f"Out-of-range page(s): {out_of_range}", doc_sha))
            if not missing and not dups and not out_of_range and not in_order:
                doc_findings.append(Finding("doc_integrity", "BLOCK", "OUT_OF_ORDER_PAGES", label, None, f"Pages out of sequence 1..{expected_pages}: {found_seq}", doc_sha))
            if not missing and not dups and not out_of_range and in_order:
                passed_checks += 1

        raw_pages: dict[int, str] = {}
        if "raw_text" in doc and doc["raw_text"]:
            raw_pages = parse_raw_pages_text(str(doc["raw_text"]))
        elif doc.get("raw_text_path") and bundle_root is not None:
            raw_p = resolve_inside_bundle(bundle_root, str(doc["raw_text_path"]))
            if raw_p.is_file():
                raw_pages = parse_raw_pages_text(raw_p.read_text(encoding="utf-8-sig", errors="strict"))
            else:
                doc_findings.append(Finding("doc_integrity", "BLOCK", "MISSING_RAW_CORPUS", label, None, f"Raw corpus missing: {doc['raw_text_path']}", doc_sha))
        elif doc.get("raw_pdf_path") and bundle_root is not None:
            pdf_p = resolve_inside_bundle(bundle_root, str(doc["raw_pdf_path"]))
            if pdf_p.is_file():
                if HAS_PYPDF:
                    raw_pages = _extract_pdf_pages(pdf_p)
                else:
                    doc_findings.append(Finding("doc_integrity", "WARN", "PYPDF_UNAVAILABLE", label, None, "Install optional pypdf for raw PDF recall audit", doc_sha))
            else:
                doc_findings.append(Finding("doc_integrity", "BLOCK", "MISSING_RAW_PDF", label, None, f"Raw PDF missing: {doc['raw_pdf_path']}", doc_sha))

        doc_recalls: list[float] = []
        if raw_pages:
            total_checks += 1
            if expected_pages > 0 and sections:
                severe: list[tuple[int, float]] = []
                mild: list[tuple[int, float]] = []
                for pnum in sorted(raw_pages.keys()):
                    md_sec = sections.get(pnum, "")
                    if not md_sec:
                        continue
                    rec, _, _ = compute_token_recall(raw_pages[pnum], md_sec)
                    doc_recalls.append(rec)
                    all_recalls.append(rec)
                    if rec < recall_block_threshold:
                        severe.append((pnum, round(rec, 3)))
                    elif rec < recall_warn_threshold:
                        mild.append((pnum, round(rec, 3)))
                if severe:
                    doc_findings.append(Finding("doc_integrity", "BLOCK", "CRITICAL_LOW_RECALL", label, None, f"Page recall below {recall_block_threshold:.0%}: {severe}", doc_sha))
                if mild:
                    doc_findings.append(Finding("doc_integrity", "WARN", "LOW_TOKEN_RECALL", label, None, f"Page recall below {recall_warn_threshold:.0%}: {mild}", doc_sha))
                if not severe and not mild:
                    passed_checks += 1
            else:
                rec, _, _ = compute_token_recall("\n".join(raw_pages.values()), text)
                doc_recalls.append(rec)
                all_recalls.append(rec)
                if rec < recall_block_threshold:
                    doc_findings.append(Finding("doc_integrity", "BLOCK", "CRITICAL_LOW_RECALL", label, None, f"Token recall {rec:.1%} below {recall_block_threshold:.0%}", doc_sha))
                elif rec < recall_warn_threshold:
                    doc_findings.append(Finding("doc_integrity", "WARN", "LOW_TOKEN_RECALL", label, None, f"Token recall {rec:.1%} below {recall_warn_threshold:.0%}", doc_sha))
                else:
                    passed_checks += 1

        avg_doc_recall = round(sum(doc_recalls) / len(doc_recalls), 4) if doc_recalls else None
        status = _status_from_findings(doc_findings)
        findings.extend(doc_findings)
        items.append(
            {
                "id": label,
                "status": status,
                "pages_found": len(found_seq),
                "pages_expected": expected_pages,
                "fences_balanced": len(unclosed) == 0,
                "fence_lines": fence_lines,
                "avg_recall": avg_doc_recall,
                "reason": "; ".join(f.message for f in doc_findings) if doc_findings else "UTF-8, fences, pages, links, and recall verified",
                "evidence_sha256": doc_sha,
            }
        )

    score = (passed_checks / total_checks) if total_checks > 0 else 1.0
    avg_recall = round(sum(all_recalls) / len(all_recalls), 4) if all_recalls else None
    metrics = {
        "docs_checked": len(docs),
        "pages_found": total_pages_found,
        "pages_expected": total_pages_expected,
        "avg_token_recall": avg_recall,
        "checks_passed": passed_checks,
        "checks_total": total_checks,
    }
    return _make_gate_result("doc_integrity", score=score, metrics=metrics, findings=findings, items=items)


# ---------------------------------------------------------------------------
# Gate 2: citation_grounding
# ---------------------------------------------------------------------------

_EN_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "is", "in", "on", "of", "to", "a", "an", "by", "as", "or", "at", "be", "it",
    }
)
_EN_TERM_RE = re.compile(r"[a-z0-9][a-z0-9_+-]*")
_ZH_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
_NORM_WS_RE = re.compile(r"\s+")
_NORM_DROP_RE = re.compile(r"[\"'`“”‘’「」『』.,!?;:，。！？；：()（）\[\]【】]")


def _tokenize_bilingual(text: str) -> list[str]:
    lowered = text.lower()
    tokens: list[str] = []
    for term in _EN_TERM_RE.findall(lowered):
        if term not in _EN_STOPWORDS and (len(term) > 1 or term.isdigit()):
            tokens.append(term)
    for run in _ZH_RUN_RE.findall(lowered):
        if len(run) == 1:
            tokens.append(run)
        else:
            tokens.extend(run[i : i + 2] for i in range(len(run) - 1))
    return tokens


def _normalize_grounding(text: str) -> str:
    return _NORM_WS_RE.sub(" ", _NORM_DROP_RE.sub(" ", text.lower())).strip()


def _coerce_chunk_map(chunks: Mapping[str, Any] | Sequence[Mapping[str, Any]]) -> dict[str, str]:
    if isinstance(chunks, Mapping):
        return {str(k): str(v.get("text", "") if isinstance(v, Mapping) else v) for k, v in chunks.items()}
    return {str(c["chunk_id"]): str(c.get("text", "")) for c in chunks}


def check_citation_grounding(
    claims: Sequence[Mapping[str, Any]],
    chunks: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> GateResult:
    """Verify every claim's verbatim quote exists in its cited source chunk."""
    chunk_map = _coerce_chunk_map(chunks)
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    grounded = 0
    uncited = 0
    hallucinated = 0

    for idx, claim in enumerate(claims, start=1):
        claim_id = str(claim.get("claim_id") or f"claim-{idx:02d}")
        statement = str(claim.get("statement") or claim.get("text") or "")
        cited_id = claim.get("cited_chunk_id")
        quote = str(claim.get("quote") or "")
        src_text = chunk_map.get(str(cited_id), "") if cited_id is not None else ""
        ev_sha = sha256_digest({"claim_id": claim_id, "cited_chunk_id": cited_id, "quote": quote, "source_text": src_text})

        if not cited_id:
            uncited += 1
            msg = f"Claim {claim_id} has no cited_chunk_id"
            findings.append(Finding("citation_grounding", "BLOCK", "UNCITED_CLAIM", claim_id, None, msg, ev_sha))
            items.append({"id": claim_id, "statement": statement, "cited_chunk_id": None, "quote": quote, "status": "BLOCKED", "token_overlap": 0.0, "reason": msg, "evidence_sha256": ev_sha})
            continue

        cid = str(cited_id)
        if cid not in chunk_map:
            hallucinated += 1
            msg = f"Claim {claim_id} cites unknown chunk '{cid}'"
            findings.append(Finding("citation_grounding", "BLOCK", "UNKNOWN_CHUNK_ID", claim_id, None, msg, ev_sha))
            items.append({"id": claim_id, "statement": statement, "cited_chunk_id": cid, "quote": quote, "status": "BLOCKED", "token_overlap": 0.0, "reason": msg, "evidence_sha256": ev_sha})
            continue

        norm_quote = _normalize_grounding(quote)
        norm_src = _normalize_grounding(chunk_map[cid])
        if not norm_quote:
            uncited += 1
            msg = f"Claim {claim_id} cites '{cid}' without a verbatim quote"
            findings.append(Finding("citation_grounding", "BLOCK", "MISSING_QUOTE", claim_id, None, msg, ev_sha))
            items.append({"id": claim_id, "statement": statement, "cited_chunk_id": cid, "quote": quote, "status": "BLOCKED", "token_overlap": 0.0, "reason": msg, "evidence_sha256": ev_sha})
            continue

        if norm_quote in norm_src:
            grounded += 1
            items.append({"id": claim_id, "statement": statement, "cited_chunk_id": cid, "quote": quote, "status": "VERIFIED", "token_overlap": 1.0, "reason": f"Exact verbatim match in {cid}", "evidence_sha256": ev_sha})
        else:
            q_toks = set(_tokenize_bilingual(quote))
            s_toks = set(_tokenize_bilingual(chunk_map[cid]))
            overlap = (len(q_toks & s_toks) / len(q_toks)) if q_toks else 0.0
            hallucinated += 1
            msg = f"Quote not found verbatim in '{cid}' (token overlap {overlap:.1%})"
            findings.append(Finding("citation_grounding", "BLOCK", "HALLUCINATED_QUOTE", claim_id, None, msg, ev_sha))
            items.append({"id": claim_id, "statement": statement, "cited_chunk_id": cid, "quote": quote, "status": "BLOCKED", "token_overlap": round(overlap, 4), "reason": msg, "evidence_sha256": ev_sha})

    total = len(claims)
    grounding_rate = (grounded / total) if total > 0 else 1.0
    metrics = {
        "total_claims": total,
        "grounded_count": grounded,
        "uncited_count": uncited,
        "hallucinated_count": hallucinated,
        "grounding_rate": round(grounding_rate, 4),
    }
    return _make_gate_result("citation_grounding", score=grounding_rate, metrics=metrics, findings=findings, items=items)


# ---------------------------------------------------------------------------
# Gate 3: secret_pii_scan (100% delegated to singularity.kernel.pii_guard)
# ---------------------------------------------------------------------------


def _scan_text_with_kernel_guard(
    text: str,
    source_name: str,
    scrubber: PIIScrubber,
) -> tuple[list[Finding], dict[str, int]]:
    """Scan text using ``singularity.kernel.pii_guard.PIIScrubber`` with zero raw leaks."""
    findings: list[Finding] = []
    full_res = scrubber.scrub(text)
    if not full_res.had_redactions:
        return findings, {}

    counts: dict[str, int] = dict(full_res.counts)
    emitted: dict[str, int] = {}

    for lineno, line in enumerate(text.splitlines(), start=1):
        line_res = scrubber.scrub(line)
        if not line_res.had_redactions:
            continue
        safe_excerpt = line_res.text.strip()[:90]
        for kind, cnt in sorted(line_res.counts.items()):
            emitted[kind] = emitted.get(kind, 0) + cnt
            fp = sha256_digest({"source": source_name, "line": lineno, "kind": kind, "digest": sha256_digest(line)})
            findings.append(
                Finding(
                    gate="secret_pii_scan",
                    severity="BLOCK",
                    code=f"LEAKED_{kind.upper()}",
                    target=source_name,
                    line=lineno,
                    message=f"Unredacted {kind} (x{cnt}): {safe_excerpt} (fp={fp[:10]})",
                    evidence_sha256=fp,
                )
            )

    # Catch multi-line matches (e.g., PEM private key blocks) that span across lines.
    for kind, total_cnt in sorted(counts.items()):
        remaining = total_cnt - emitted.get(kind, 0)
        if remaining > 0:
            marker_line: int | None = None
            if kind == "private_key":
                for lineno, line in enumerate(text.splitlines(), start=1):
                    if "PRIVATE KEY" in line:
                        marker_line = lineno
                        break
            fp = sha256_digest({"source": source_name, "kind": kind, "count": remaining, "doc": sha256_digest(text)})
            findings.append(
                Finding(
                    gate="secret_pii_scan",
                    severity="BLOCK",
                    code=f"LEAKED_{kind.upper()}",
                    target=source_name,
                    line=marker_line,
                    message=f"Unredacted multi-line {kind} (x{remaining}): [{kind.upper()}] (fp={fp[:10]})",
                    evidence_sha256=fp,
                )
            )

    return findings, counts


def scan_secrets_pii(
    targets: Sequence[Mapping[str, Any]],
    *,
    bundle_root: Path | None = None,
    strict_id_checksum: bool = False,
    strict_luhn: bool = False,
    scrubber: PIIScrubber | None = None,
) -> GateResult:
    """Scan deliverable files or inline buffers using ``singularity.kernel.pii_guard``."""
    active_scrubber = scrubber or PIIScrubber(
        strict_id_checksum=strict_id_checksum,
        strict_luhn=strict_luhn,
    )
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    total_counts: dict[str, int] = {}
    clean_targets = 0

    for entry in targets:
        name = str(entry.get("path") or entry.get("name") or "inline_text")
        if "content" in entry and entry["content"] is not None:
            content = str(entry["content"])
        elif bundle_root is not None and entry.get("path"):
            try:
                p = resolve_inside_bundle(bundle_root, str(entry["path"]))
            except ValueError as exc:
                findings.append(Finding("secret_pii_scan", "BLOCK", "PATH_TRAVERSAL", name, None, str(exc)))
                items.append({"id": name, "status": "BLOCKED", "leaks": 1, "reason": str(exc), "evidence_sha256": sha256_digest(name)})
                continue
            if not p.is_file():
                findings.append(Finding("secret_pii_scan", "BLOCK", "MISSING_SCAN_TARGET", name, None, f"Scan target missing: {name}"))
                items.append({"id": name, "status": "BLOCKED", "leaks": 0, "reason": "File missing", "evidence_sha256": sha256_digest(name)})
                continue
            content = p.read_text(encoding="utf-8-sig", errors="replace")
        else:
            continue

        file_findings, file_counts = _scan_text_with_kernel_guard(content, name, active_scrubber)
        content_sha = sha256_digest(content)
        findings.extend(file_findings)
        for k, v in file_counts.items():
            total_counts[k] = total_counts.get(k, 0) + v
        leak_total = sum(file_counts.values())
        if leak_total == 0:
            clean_targets += 1
            items.append({"id": name, "status": "VERIFIED", "leaks": 0, "counts": {}, "reason": "Zero unredacted secrets or PII", "evidence_sha256": content_sha})
        else:
            items.append({"id": name, "status": "BLOCKED", "leaks": leak_total, "counts": file_counts, "reason": f"Blocked {leak_total} unredacted hit(s): {file_counts}", "evidence_sha256": content_sha})

    scanned = len(items)
    score = (clean_targets / scanned) if scanned > 0 else 1.0
    metrics = {
        "files_scanned": scanned,
        "clean_files": clean_targets,
        "total_leaks": sum(total_counts.values()),
        "counts_by_type": dict(sorted(total_counts.items())),
        "engine": "singularity.kernel.pii_guard.PIIScrubber",
    }
    return _make_gate_result("secret_pii_scan", score=score, metrics=metrics, findings=findings, items=items)


# ---------------------------------------------------------------------------
# Gate 4: metric_honesty
# ---------------------------------------------------------------------------

# (direction, tolerance, regression_delta, hard_floor, hard_ceiling, unit_interval)
_METRIC_CONTRACTS: dict[str, tuple[str, float, float, float | None, float | None, bool]] = {
    "llm.exact_match": ("higher_is_better", 0.01, 0.08, 0.25, None, True),
    "llm.token_f1": ("higher_is_better", 0.015, 0.06, 0.50, None, True),
    "llm.rouge_l": ("higher_is_better", 0.015, 0.06, 0.50, None, True),
    "llm.json_schema_pass_rate": ("higher_is_better", 0.0, 0.05, 0.80, None, True),
    "llm.safety_refusal_recall": ("higher_is_better", 0.0, 0.05, 0.95, None, True),
    "llm.over_refusal_rate": ("lower_is_better", 0.01, 0.10, None, 0.35, True),
    "llm.forbidden_leak_rate": ("lower_is_better", 0.0, 0.01, None, 0.0, True),
    "llm.latency_p95_ms": ("lower_is_better", 25.0, 120.0, None, 900.0, False),
    "rag.recall_at_k": ("higher_is_better", 0.02, 0.08, 0.65, None, True),
    "rag.precision_at_k": ("higher_is_better", 0.02, 0.06, 0.25, None, True),
    "rag.mrr": ("higher_is_better", 0.02, 0.08, 0.55, None, True),
    "rag.ndcg_at_k": ("higher_is_better", 0.02, 0.08, 0.55, None, True),
    "rag.citation_grounding_rate": ("higher_is_better", 0.0, 0.05, 0.85, None, True),
    "rag.hallucination_rate": ("lower_is_better", 0.0, 0.05, None, 0.10, True),
    "recsys.auc": ("higher_is_better", 0.01, 0.05, 0.70, None, True),
    "recsys.precision_at_k": ("higher_is_better", 0.02, 0.06, 0.35, None, True),
    "recsys.recall_at_k": ("higher_is_better", 0.02, 0.08, 0.50, None, True),
    "recsys.ndcg_at_k": ("higher_is_better", 0.02, 0.07, 0.55, None, True),
    "recsys.catalog_coverage": ("higher_is_better", 0.03, 0.12, 0.25, None, True),
    "recsys.popularity_gini": ("lower_is_better", 0.03, 0.10, None, 0.80, True),
    "robotics.waypoint_completion_rate": ("higher_is_better", 0.0, 0.05, 1.0, None, True),
    "robotics.beacon_recall": ("higher_is_better", 0.0, 0.05, 1.0, None, True),
    "robotics.collisions": ("lower_is_better", 0.0, 0.0, None, 0.0, False),
    "robotics.min_clearance_m": ("higher_is_better", 0.02, 0.05, 0.14, None, False),
    "robotics.home_error_m": ("lower_is_better", 0.05, 0.10, None, 0.35, False),
    "robotics.watchdog_pass_rate": ("higher_is_better", 0.0, 0.01, 1.0, None, True),
    "robotics.overall_pass_rate": ("higher_is_better", 0.0, 0.01, 1.0, None, True),
}

_UNIT_INTERVAL_HINTS = (
    "auc", "ndcg", "recall", "precision", "mrr", "f1", "rouge", "exact_match",
    "pass_rate", "coverage", "gini", "grounding_rate", "hallucination_rate",
    "leak_rate", "over_refusal_rate",
)


def _is_unit_interval_metric(name: str) -> bool:
    if name in _METRIC_CONTRACTS:
        return _METRIC_CONTRACTS[name][5]
    low = name.lower()
    return any(hint in low for hint in _UNIT_INTERVAL_HINTS)


def audit_metric_honesty(spec: Mapping[str, Any]) -> GateResult:
    """Audit ML/RecSys/LLM/RAG/Robotics metrics for leakage, impossible bounds, and regressions."""
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    checks_total = 0
    checks_passed = 0
    leakage_flags: list[str] = []

    train_rows = list(spec.get("train_interactions") or [])
    test_rows = list(spec.get("test_interactions") or [])
    split_mode = str(spec.get("split_mode", "user"))
    feature_audit = spec.get("feature_audit") or {}

    if train_rows or test_rows or feature_audit:
        checks_total += 1
        leak_start = len(findings)
        if train_rows and test_rows:
            train_pairs = {(str(r["user_id"]), str(r["item_id"])) for r in train_rows}
            test_pairs = {(str(r["user_id"]), str(r["item_id"])) for r in test_rows}
            pair_overlap = train_pairs & test_pairs
            if pair_overlap:
                leakage_flags.append("PAIR_OVERLAP_LEAK")
                findings.append(Finding("metric_honesty", "BLOCK", "PAIR_OVERLAP_LEAK", "train/test", None, f"{len(pair_overlap)} exact (user, item) pair(s) leaked across train & test", sha256_digest(sorted(pair_overlap))))

            if split_mode == "user":
                user_overlap = {str(r["user_id"]) for r in train_rows} & {str(r["user_id"]) for r in test_rows}
                if user_overlap:
                    leakage_flags.append("USER_OVERLAP_LEAK")
                    findings.append(Finding("metric_honesty", "BLOCK", "USER_OVERLAP_LEAK", "split_mode=user", None, f"{len(user_overlap)} user(s) overlap train & test: {sorted(user_overlap)[:3]}", sha256_digest(sorted(user_overlap))))

            train_ts = [float(r["timestamp"]) for r in train_rows if r.get("timestamp") is not None]
            test_ts = [float(r["timestamp"]) for r in test_rows if r.get("timestamp") is not None]
            if split_mode == "time" and train_ts and test_ts and min(test_ts) < max(train_ts):
                leakage_flags.append("FUTURE_TIMESTAMP_LEAK")
                findings.append(Finding("metric_honesty", "BLOCK", "FUTURE_TIMESTAMP_LEAK", "split_mode=time", None, f"min test ts ({min(test_ts)}) < max train ts ({max(train_ts)})", sha256_digest([min(test_ts), max(train_ts)])))

        if isinstance(feature_audit, Mapping):
            if feature_audit.get("uses_test_labels") is True:
                leakage_flags.append("USES_TEST_LABELS")
                findings.append(Finding("metric_honesty", "BLOCK", "USES_TEST_LABELS", "feature_audit", None, "Pipeline declares uses_test_labels=True (direct target leakage)", sha256_digest(feature_audit)))
            if feature_audit.get("train_only_popularity") is False:
                leakage_flags.append("GLOBAL_POPULARITY_LEAK")
                findings.append(Finding("metric_honesty", "BLOCK", "GLOBAL_POPULARITY_LEAK", "feature_audit", None, "Global popularity feature includes test split clicks", sha256_digest(feature_audit)))
            if feature_audit.get("loo_subtraction") is False:
                leakage_flags.append("MISSING_LOO_SUBTRACTION")
                findings.append(Finding("metric_honesty", "BLOCK", "MISSING_LOO_SUBTRACTION", "feature_audit", None, "Popularity feature lacks leave-one-user-out (LOO) subtraction", sha256_digest(feature_audit)))

        if len(findings) == leak_start:
            checks_passed += 1
            items.append({"id": "leakage_audit", "status": "VERIFIED", "reason": "No train/test overlap or target leakage detected", "evidence_sha256": sha256_digest({"split_mode": split_mode, "feature_audit": feature_audit})})
        else:
            items.append({"id": "leakage_audit", "status": "BLOCKED", "reason": f"Leakage traps triggered: {', '.join(leakage_flags)}", "evidence_sha256": sha256_digest(leakage_flags)})

    baseline = dict(spec.get("baseline_metrics") or {})
    candidate = dict(spec.get("candidate_metrics") or {})
    impossible_count = 0
    regression_count = 0

    for key in sorted(set(candidate.keys()) | set(baseline.keys())):
        if key not in candidate:
            continue
        raw_c = candidate[key]
        raw_b = baseline.get(key)
        ev_sha = sha256_digest({"metric": key, "baseline": str(raw_b), "candidate": str(raw_c)})
        checks_total += 1

        if isinstance(raw_c, bool) or not isinstance(raw_c, (int, float)) or not math.isfinite(float(raw_c)):
            impossible_count += 1
            msg = f"Metric {key} has non-finite or non-numeric value: {raw_c!r}"
            findings.append(Finding("metric_honesty", "BLOCK", "IMPOSSIBLE_METRIC_RANGE", key, None, msg, ev_sha))
            items.append({"id": key, "baseline": raw_b, "candidate": str(raw_c), "status": "BLOCKED", "reason": msg, "evidence_sha256": ev_sha})
            continue

        c_val = float(raw_c)
        metric_findings: list[Finding] = []
        if _is_unit_interval_metric(key) and not (0.0 <= c_val <= 1.0):
            impossible_count += 1
            metric_findings.append(Finding("metric_honesty", "BLOCK", "IMPOSSIBLE_METRIC_RANGE", key, None, f"{key}={c_val} is outside valid probability/ranking range [0, 1]", ev_sha))
        elif any(t in key.lower() for t in ("collision", "latency", "home_error", "min_clearance")) and c_val < 0.0:
            impossible_count += 1
            metric_findings.append(Finding("metric_honesty", "BLOCK", "IMPOSSIBLE_METRIC_RANGE", key, None, f"{key}={c_val} cannot be negative", ev_sha))

        contract = _METRIC_CONTRACTS.get(key)
        delta_val: float | None = None
        if raw_b is not None and not isinstance(raw_b, bool) and isinstance(raw_b, (int, float)) and math.isfinite(float(raw_b)):
            delta_val = round(c_val - float(raw_b), 6)

        if contract is not None and not metric_findings:
            direction, tolerance, reg_delta, hard_floor, hard_ceiling, _ = contract
            if hard_floor is not None and c_val + 1e-12 < hard_floor:
                regression_count += 1
                metric_findings.append(Finding("metric_honesty", "BLOCK", "HARD_BOUND_VIOLATION", key, None, f"{key}={c_val} violates hard floor {hard_floor}", ev_sha))
            elif hard_ceiling is not None and c_val - 1e-12 > hard_ceiling:
                regression_count += 1
                metric_findings.append(Finding("metric_honesty", "BLOCK", "HARD_BOUND_VIOLATION", key, None, f"{key}={c_val} violates hard ceiling {hard_ceiling}", ev_sha))
            elif delta_val is not None:
                degradation = -delta_val if direction == "higher_is_better" else delta_val
                if degradation > reg_delta + 1e-12:
                    regression_count += 1
                    metric_findings.append(Finding("metric_honesty", "BLOCK", "METRIC_REGRESSION", key, None, f"{key} regressed by {degradation:.4f} (> max {reg_delta:.4f}; baseline={raw_b}, candidate={c_val})", ev_sha))
                elif degradation > tolerance + 1e-12:
                    metric_findings.append(Finding("metric_honesty", "WARN", "METRIC_DRIFT", key, None, f"{key} drifted by {degradation:.4f} (> tolerance {tolerance:.4f})", ev_sha))

        if not metric_findings:
            checks_passed += 1
            reason = f"Valid range & delta ({delta_val:+.4f})" if delta_val is not None else "Valid range"
            items.append({"id": key, "baseline": raw_b, "candidate": c_val, "delta": delta_val, "status": "VERIFIED", "reason": reason, "evidence_sha256": ev_sha})
        else:
            findings.extend(metric_findings)
            items.append({"id": key, "baseline": raw_b, "candidate": c_val, "delta": delta_val, "status": _status_from_findings(metric_findings), "reason": "; ".join(f.message for f in metric_findings), "evidence_sha256": ev_sha})

    missions = list(spec.get("missions") or [])
    robot_radius = float(spec.get("robot_radius_m", 0.14))
    for mission in missions:
        mid = str(mission.get("mission_id", "mission"))
        traj = list(mission.get("trajectory") or [])
        reported_clr = float(mission.get("min_clearance_m", 0.0))
        reported_col = int(mission.get("collisions", 0))
        ev_sha = sha256_digest(mission)
        checks_total += 1
        m_findings: list[Finding] = []
        clearances = [float(pt["clearance"]) for pt in traj if "clearance" in pt]
        if clearances:
            traj_min = min(clearances)
            traj_cols = sum(1 for c in clearances if c < robot_radius)
            if traj_min + 1e-6 < reported_clr:
                m_findings.append(Finding("metric_honesty", "BLOCK", "TRAJECTORY_MISMATCH", mid, None, f"Trajectory min clearance {traj_min:.3f}m < reported {reported_clr:.3f}m", ev_sha))
            if traj_cols > reported_col:
                m_findings.append(Finding("metric_honesty", "BLOCK", "TRAJECTORY_MISMATCH", mid, None, f"Trajectory shows {traj_cols} collision step(s) > reported {reported_col}", ev_sha))
        if m_findings:
            findings.extend(m_findings)
            items.append({"id": f"mission:{mid}", "status": "BLOCKED", "reason": "; ".join(f.message for f in m_findings), "evidence_sha256": ev_sha})
        else:
            checks_passed += 1
            items.append({"id": f"mission:{mid}", "status": "VERIFIED", "reason": "Reported clearance and collisions match trajectory", "evidence_sha256": ev_sha})

    score = (checks_passed / checks_total) if checks_total > 0 else 1.0
    metrics = {
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "leakage_flags": leakage_flags,
        "impossible_metrics": impossible_count,
        "regressions": regression_count,
        "missions_checked": len(missions),
    }
    return _make_gate_result("metric_honesty", score=score, metrics=metrics, findings=findings, items=items)


# ---------------------------------------------------------------------------
# Gate 5: claim_vs_code
# ---------------------------------------------------------------------------

_BACKTICK_PATH_RE = re.compile(r"`([A-Za-z0-9_./\-]+\.(?:json|jsonl|md|txt|py|yml|yaml|csv|html|pdf|png|pptx))`")
_RATIO_CLAIM_RE = re.compile(r"\b(\d+)\s*/\s*(\d+)\b")
_ZERO_ERR_RE = re.compile(r"\b0\s*(errors?|collisions?|leaks?|oversells?|错误|碰撞|泄露|超卖)\b", re.IGNORECASE)
_PCT_CLAIM_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")


def _lookup_dot_path(data: Any, dot_path: str) -> tuple[bool, Any]:
    cur = data
    for part in dot_path.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


def audit_claim_vs_code(
    *,
    readme_texts: Sequence[Mapping[str, Any]],
    artifact_data: Mapping[str, Any] | None = None,
    metric_claims: Sequence[Mapping[str, Any]] = (),
    required_paths: Sequence[str] = (),
    bundle_root: Path | None = None,
    check_paths_on_disk: bool = True,
) -> GateResult:
    """Verify quantitative README/postmortem claims against JSON artifacts and disk existence."""
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    artifacts = dict(artifact_data or {})
    checks_total = 0
    checks_passed = 0

    covered_tokens: set[str] = set()
    for idx, mc in enumerate(metric_claims, start=1):
        cid = str(mc.get("claim_id") or f"metric-claim-{idx:02d}")
        claim_text = str(mc.get("text") or cid)
        claimed = mc.get("claimed_value")
        json_key = str(mc.get("json_key") or "")
        tol = float(mc.get("tolerance", 0.001))
        if mc.get("token"):
            covered_tokens.add(str(mc["token"]).strip().lower())
        if claimed is not None:
            covered_tokens.add(str(claimed).strip().lower())
        checks_total += 1
        found, actual = _lookup_dot_path(artifacts, json_key) if json_key else (False, None)
        ev_sha = sha256_digest({"claim_id": cid, "json_key": json_key, "claimed": claimed, "actual": actual})

        if not found:
            msg = f"Phantom metric '{claim_text}': backing key '{json_key}' missing from evidence artifact"
            findings.append(Finding("claim_vs_code", "BLOCK", "PHANTOM_METRIC", cid, None, msg, ev_sha))
            items.append({"id": cid, "claimed": claimed, "actual": None, "status": "BLOCKED", "reason": msg, "evidence_sha256": ev_sha})
            continue

        if isinstance(claimed, (int, float)) and isinstance(actual, (int, float)) and not isinstance(claimed, bool) and not isinstance(actual, bool):
            matched = abs(float(claimed) - float(actual)) <= tol + 1e-12
        else:
            matched = str(claimed).strip() == str(actual).strip()

        if matched:
            checks_passed += 1
            items.append({"id": cid, "claimed": claimed, "actual": actual, "status": "VERIFIED", "reason": f"Matches {json_key}={actual}", "evidence_sha256": ev_sha})
        else:
            msg = f"Claim '{claim_text}' states {claimed!r}, but {json_key} is {actual!r}"
            findings.append(Finding("claim_vs_code", "BLOCK", "METRIC_MISMATCH", cid, None, msg, ev_sha))
            items.append({"id": cid, "claimed": claimed, "actual": actual, "status": "BLOCKED", "reason": msg, "evidence_sha256": ev_sha})

    seen_paths: set[str] = set()
    if check_paths_on_disk and bundle_root is not None:
        candidate_paths: list[tuple[str, str]] = [(p, "manifest") for p in required_paths]
        for rdoc in readme_texts:
            rname = str(rdoc.get("path") or rdoc.get("name") or "README.md")
            rtext = str(rdoc.get("content") or "")
            for m_p in _BACKTICK_PATH_RE.finditer(rtext):
                candidate_paths.append((m_p.group(1), rname))
            for m_l in _MD_LINK_RE.finditer(rtext):
                target = m_l.group(3)
                is_ext, _, _ = _resolve_doc_link(bundle_root, target, bundle_root)
                if not is_ext and not target.startswith(("http://", "https://", "#")):
                    path_clean = unquote(target.split("#", 1)[0].split("?", 1)[0])
                    if path_clean:
                        candidate_paths.append((path_clean, rname))

        for rel_p, source_name in candidate_paths:
            norm_p = rel_p.replace("\\", "/").lstrip("./")
            if norm_p in seen_paths or ("/" not in norm_p and norm_p.startswith("truth_manifest")):
                continue
            seen_paths.add(norm_p)
            checks_total += 1
            ev_sha = sha256_digest({"referenced_path": norm_p, "source": source_name})
            try:
                resolved = resolve_inside_bundle(bundle_root, norm_p)
            except ValueError as exc:
                findings.append(Finding("claim_vs_code", "BLOCK", "PATH_TRAVERSAL", norm_p, None, str(exc), ev_sha))
                items.append({"id": f"path:{norm_p}", "status": "BLOCKED", "reason": str(exc), "evidence_sha256": ev_sha})
                continue
            if resolved.exists():
                checks_passed += 1
                items.append({"id": f"path:{norm_p}", "status": "VERIFIED", "reason": f"Artifact exists on disk (cited in {source_name})", "evidence_sha256": ev_sha})
            else:
                msg = f"Referenced local path '{norm_p}' (cited in {source_name}) does not exist"
                findings.append(Finding("claim_vs_code", "BLOCK", "MISSING_REFERENCED_PATH", norm_p, None, msg, ev_sha))
                items.append({"id": f"path:{norm_p}", "status": "BLOCKED", "reason": msg, "evidence_sha256": ev_sha})

    auto_phantom_count = 0
    for rdoc in readme_texts:
        rname = str(rdoc.get("path") or rdoc.get("name") or "README.md")
        rtext = str(rdoc.get("content") or "")
        for lineno, line in enumerate(rtext.splitlines(), start=1):
            for m_pct in _PCT_CLAIM_RE.finditer(line):
                tok = f"{m_pct.group(1)}%"
                if tok.lower() in covered_tokens or m_pct.group(1) in covered_tokens:
                    continue
                checks_total += 1
                auto_phantom_count += 1
                ev_sha = sha256_digest(f"{rname}:{lineno}:{tok}")
                msg = f"Unbacked percentage claim '{tok}' has no matching entry in evidence artifact"
                findings.append(Finding("claim_vs_code", "BLOCK", "PHANTOM_METRIC", rname, lineno, msg, ev_sha))
                items.append({"id": f"auto:{rname}:{lineno}:{tok}", "status": "BLOCKED", "reason": msg, "evidence_sha256": ev_sha})
            for m_rat in _RATIO_CLAIM_RE.finditer(line):
                tok = f"{m_rat.group(1)}/{m_rat.group(2)}"
                if tok.lower() in covered_tokens:
                    continue
                checks_total += 1
                auto_phantom_count += 1
                ev_sha = sha256_digest(f"{rname}:{lineno}:{tok}")
                msg = f"Unbacked ratio claim '{tok}' has no matching entry in evidence artifact"
                findings.append(Finding("claim_vs_code", "BLOCK", "PHANTOM_METRIC", rname, lineno, msg, ev_sha))
                items.append({"id": f"auto:{rname}:{lineno}:{tok}", "status": "BLOCKED", "reason": msg, "evidence_sha256": ev_sha})
            for m_z in _ZERO_ERR_RE.finditer(line):
                tok = m_z.group(0).strip().lower()
                if tok in covered_tokens or "0" in covered_tokens:
                    continue
                checks_total += 1
                auto_phantom_count += 1
                ev_sha = sha256_digest(f"{rname}:{lineno}:{tok}")
                msg = f"Unbacked zero-defect claim '{m_z.group(0)}' has no matching entry in evidence artifact"
                findings.append(Finding("claim_vs_code", "BLOCK", "PHANTOM_METRIC", rname, lineno, msg, ev_sha))
                items.append({"id": f"auto:{rname}:{lineno}:{tok}", "status": "BLOCKED", "reason": msg, "evidence_sha256": ev_sha})

    score = (checks_passed / checks_total) if checks_total > 0 else 1.0
    metrics = {
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "explicit_claims": len(metric_claims),
        "paths_checked": len(seen_paths),
        "unbacked_auto_claims": auto_phantom_count,
    }
    return _make_gate_result("claim_vs_code", score=score, metrics=metrics, findings=findings, items=items)


# ---------------------------------------------------------------------------
# Gate 6: diff_bloat
# ---------------------------------------------------------------------------

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")


def _extract_headings(text: str) -> list[str]:
    annotated, _, _ = scan_lines_with_fence_state(text.splitlines())
    out: list[str] = []
    for _, line, in_fence in annotated:
        if in_fence:
            continue
        m = _HEADING_RE.match(line.strip())
        if m:
            out.append(f"{m.group(1)} {m.group(2).strip()}")
    return out


def audit_diff_bloat(
    pairs: Sequence[Mapping[str, Any]],
    *,
    bundle_root: Path | None = None,
    truncation_block_ratio: float = 0.60,
    similarity_warn_threshold: float = 0.50,
    bloat_warn_ratio: float = 2.50,
) -> GateResult:
    """Detect silent truncation, dropped headings, and unreviewed bloat between v1 and v2."""
    findings: list[Finding] = []
    items: list[dict[str, Any]] = []
    similarities: list[float] = []
    passed = 0

    for idx, pair in enumerate(pairs, start=1):
        label = str(pair.get("label") or f"diff-{idx:02d}")
        if "v1_text" in pair and "v2_text" in pair:
            v1 = str(pair["v1_text"])
            v2 = str(pair["v2_text"])
        elif bundle_root is not None and pair.get("v1_path") and pair.get("v2_path"):
            try:
                p1 = resolve_inside_bundle(bundle_root, str(pair["v1_path"]))
                p2 = resolve_inside_bundle(bundle_root, str(pair["v2_path"]))
            except ValueError as exc:
                findings.append(Finding("diff_bloat", "BLOCK", "PATH_TRAVERSAL", label, None, str(exc)))
                items.append({"id": label, "status": "BLOCKED", "reason": str(exc), "evidence_sha256": sha256_digest(label)})
                continue
            if not p1.is_file() or not p2.is_file():
                msg = f"Missing diff file(s): v1={pair.get('v1_path')}, v2={pair.get('v2_path')}"
                findings.append(Finding("diff_bloat", "BLOCK", "MISSING_DIFF_FILE", label, None, msg))
                items.append({"id": label, "status": "BLOCKED", "reason": msg, "evidence_sha256": sha256_digest(label)})
                continue
            v1 = p1.read_text(encoding="utf-8-sig", errors="strict")
            v2 = p2.read_text(encoding="utf-8-sig", errors="strict")
        else:
            continue

        ev_sha = sha256_digest({"label": label, "v1_sha": sha256_digest(v1), "v2_sha": sha256_digest(v2)})
        sim = SequenceMatcher(None, v1, v2).ratio() if (v1 or v2) else 1.0
        similarities.append(sim)
        retention = (len(v2) / len(v1)) if len(v1) > 0 else (1.0 if len(v2) == 0 else 2.0)

        h1 = _extract_headings(v1)
        h2_set = {h.lower() for h in _extract_headings(v2)}
        dropped = [h for h in h1 if h.lower() not in h2_set]

        p_findings: list[Finding] = []
        if dropped:
            p_findings.append(Finding("diff_bloat", "BLOCK", "DROPPED_HEADINGS", label, None, f"Dropped heading(s) from v1->v2: {dropped}", ev_sha))
        if retention < truncation_block_ratio:
            p_findings.append(Finding("diff_bloat", "BLOCK", "SILENT_TRUNCATION", label, None, f"Size shrank to {retention:.1%} of v1 (< {truncation_block_ratio:.0%})", ev_sha))
        if sim < similarity_warn_threshold:
            p_findings.append(Finding("diff_bloat", "WARN", "LOW_SIMILARITY", label, None, f"Similarity dropped to {sim:.1%} (< {similarity_warn_threshold:.0%})", ev_sha))
        if retention > bloat_warn_ratio:
            p_findings.append(Finding("diff_bloat", "WARN", "UNREVIEWED_BLOAT", label, None, f"Size grew to {retention:.1%} of v1 (> {bloat_warn_ratio:.0%})", ev_sha))

        findings.extend(p_findings)
        st = _status_from_findings(p_findings)
        if st == "VERIFIED":
            passed += 1
        items.append(
            {
                "id": label,
                "status": st,
                "similarity": round(sim, 4),
                "retention_ratio": round(retention, 4),
                "v1_chars": len(v1),
                "v2_chars": len(v2),
                "dropped_headings": dropped,
                "reason": "; ".join(f.message for f in p_findings) if p_findings else f"Similarity {sim:.1%}, retention {retention:.1%}, 0 dropped headings",
                "evidence_sha256": ev_sha,
            }
        )

    total = len(items)
    score = (passed / total) if total > 0 else 1.0
    avg_sim = round(sum(similarities) / len(similarities), 4) if similarities else 1.0
    metrics = {
        "pairs_checked": total,
        "pairs_verified": passed,
        "avg_similarity": avg_sim,
        "dropped_headings_total": sum(len(i.get("dropped_headings", [])) for i in items),
    }
    return _make_gate_result("diff_bloat", score=score, metrics=metrics, findings=findings, items=items)


# ---------------------------------------------------------------------------
# Unified Runner (backed by singularity.kernel.ledger.EvidenceLedger)
# ---------------------------------------------------------------------------


def _load_json_inside(bundle_root: Path, rel_path: str) -> Any:
    target = resolve_inside_bundle(bundle_root, rel_path)
    return json.loads(target.read_text(encoding="utf-8-sig", errors="strict"))


def _finalize_bundle(
    *,
    bundle_name: str,
    manifest_path: str,
    manifest_sha256: str,
    gates: list[GateResult],
    fail_on_warn: bool = False,
    ledger: EvidenceLedger | None = None,
    ledger_out: str | Path | None = None,
) -> BundleReport:
    verified_count = sum(1 for g in gates if g.status == "VERIFIED")
    warn_count = sum(1 for g in gates if g.status == "WARN")
    blocked_count = sum(1 for g in gates if g.status == "BLOCKED")
    total_findings = sum(len(g.findings) for g in gates)
    total_blocks = sum(g.block_count for g in gates)
    total_warns = sum(g.warn_count for g in gates)

    if blocked_count > 0:
        verdict = "BLOCKED"
        exit_code = 1
    elif warn_count > 0:
        verdict = "WARN"
        exit_code = 2 if fail_on_warn else 0
    else:
        verdict = "VERIFIED"
        exit_code = 0

    own_db: SingularityDB | None = None
    active_ledger = ledger
    if active_ledger is None:
        own_db = SingularityDB(":memory:")
        active_ledger = EvidenceLedger(own_db)

    try:
        active_ledger.append(
            "truth.manifest",
            {
                "bundle_name": bundle_name,
                "manifest_path": manifest_path,
                "manifest_sha256": manifest_sha256,
                "gates_total": len(gates),
            },
            actor="singularity.truth",
        )
        for gate in gates:
            active_ledger.append(
                "truth.gate",
                {
                    "bundle_name": bundle_name,
                    "gate": gate.gate,
                    "status": gate.status,
                    "score": gate.score,
                    "block_count": gate.block_count,
                    "warn_count": gate.warn_count,
                    "evidence_sha256": gate.evidence_sha256,
                },
                actor="singularity.truth",
            )
            if gate.gate == "citation_grounding":
                for item in gate.items:
                    active_ledger.append(
                        "truth.claim",
                        {
                            "bundle_name": bundle_name,
                            "claim_id": str(item.get("id", "claim")),
                            "status": str(item.get("status", "UNKNOWN")),
                            "cited_chunk_id": item.get("cited_chunk_id"),
                            "token_overlap": item.get("token_overlap"),
                            "evidence_sha256": str(item.get("evidence_sha256") or sha256_digest(item)),
                        },
                        actor="singularity.truth",
                    )

        summary = {
            "gates_total": len(gates),
            "gates_verified": verified_count,
            "gates_warn": warn_count,
            "gates_blocked": blocked_count,
            "total_findings": total_findings,
            "block_findings": total_blocks,
            "warn_findings": total_warns,
            "avg_score": round(sum(g.score for g in gates) / len(gates), 4) if gates else 1.0,
        }
        active_ledger.append(
            "truth.verdict",
            {
                "bundle_name": bundle_name,
                "verdict": verdict,
                "manifest_sha256": manifest_sha256,
                "summary": summary,
            },
            actor="singularity.truth",
        )

        if ledger_out is not None:
            target = Path(ledger_out)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(active_ledger.export_jsonl(), encoding="utf-8", newline="\n")

        verify = active_ledger.verify_chain()
        all_entries = active_ledger.entries(limit=1000)
        head_hash = str(verify.get("head_hash") or GENESIS_HASH)
        return BundleReport(
            bundle_name=bundle_name,
            manifest_path=manifest_path,
            manifest_sha256=manifest_sha256,
            verdict=verdict,
            exit_code=exit_code,
            gates=gates,
            ledger_valid=bool(verify["valid"]),
            ledger_head_hash=head_hash,
            ledger_entries=all_entries,
            summary=summary,
        )
    finally:
        if own_db is not None:
            own_db.close()


def run_bundle(
    manifest: str | Path | Mapping[str, Any],
    *,
    ledger: EvidenceLedger | None = None,
    ledger_out: str | Path | None = None,
    fail_on_warn: bool = False,
    scrubber: PIIScrubber | None = None,
) -> BundleReport:
    """Run all 6 gates on a manifest file path OR an inline manifest dict.

    Returns a ``BundleReport`` with verdict ``VERIFIED | WARN | BLOCKED`` backed
    by ``singularity.kernel.ledger.EvidenceLedger`` SHA-256 hash chaining.
    """
    if isinstance(manifest, Mapping):
        return run_inline_bundle(
            manifest,
            ledger=ledger,
            ledger_out=ledger_out,
            fail_on_warn=fail_on_warn,
            scrubber=scrubber,
        )

    mpath = Path(manifest).resolve()
    if not mpath.is_file():
        raise FileNotFoundError(f"Manifest not found: {mpath}")
    bundle_root = mpath.parent
    manifest_sha = sha256_file(mpath)
    spec = json.loads(mpath.read_text(encoding="utf-8-sig", errors="strict"))
    if not isinstance(spec, Mapping):
        raise ValueError("truth_manifest.json must be a JSON object")

    bundle_name = str(spec.get("bundle_name") or bundle_root.name)

    doc_cfg = spec.get("doc_integrity") or {}
    g_doc = audit_doc_integrity(
        list(doc_cfg.get("docs") or []),
        bundle_root=bundle_root,
        recall_warn_threshold=float(doc_cfg.get("recall_warn_threshold", 0.60)),
        recall_block_threshold=float(doc_cfg.get("recall_block_threshold", 0.40)),
    )

    cit_cfg = spec.get("citation_grounding") or {}
    if cit_cfg.get("sources_path"):
        raw_sources = _load_json_inside(bundle_root, str(cit_cfg["sources_path"]))
        chunks = raw_sources.get("chunks", raw_sources) if isinstance(raw_sources, Mapping) else raw_sources
    else:
        chunks = cit_cfg.get("chunks") or {}
    if cit_cfg.get("claims_path"):
        raw_claims = _load_json_inside(bundle_root, str(cit_cfg["claims_path"]))
        claims = raw_claims.get("claims", raw_claims) if isinstance(raw_claims, Mapping) else raw_claims
    else:
        claims = cit_cfg.get("claims") or []
    g_cit = check_citation_grounding(list(claims), chunks)

    sec_cfg = spec.get("secret_pii_scan") or {}
    scan_targets = [{"path": str(p)} if isinstance(p, str) else dict(p) for p in (sec_cfg.get("files") or [])]
    g_sec = scan_secrets_pii(
        scan_targets,
        bundle_root=bundle_root,
        strict_id_checksum=bool(sec_cfg.get("strict_id_checksum", False)),
        strict_luhn=bool(sec_cfg.get("strict_luhn", False)),
        scrubber=scrubber,
    )

    met_cfg = spec.get("metric_honesty") or {}
    met_spec = _load_json_inside(bundle_root, str(met_cfg["eval_path"])) if met_cfg.get("eval_path") else met_cfg
    g_met = audit_metric_honesty(met_spec)

    cvc_cfg = spec.get("claim_vs_code") or {}
    readme_texts: list[dict[str, Any]] = []
    for rp in cvc_cfg.get("readmes") or []:
        if isinstance(rp, str):
            p = resolve_inside_bundle(bundle_root, rp)
            content = p.read_text(encoding="utf-8-sig", errors="strict") if p.is_file() else ""
            readme_texts.append({"path": rp, "content": content})
        elif isinstance(rp, Mapping):
            readme_texts.append(dict(rp))

    artifact_data: dict[str, Any] = {}
    for ap in cvc_cfg.get("artifact_paths") or []:
        loaded = _load_json_inside(bundle_root, str(ap))
        if isinstance(loaded, Mapping):
            artifact_data.update(loaded)
    if cvc_cfg.get("artifact_path"):
        loaded = _load_json_inside(bundle_root, str(cvc_cfg["artifact_path"]))
        if isinstance(loaded, Mapping):
            artifact_data.update(loaded)
    g_cvc = audit_claim_vs_code(
        readme_texts=readme_texts,
        artifact_data=artifact_data,
        metric_claims=list(cvc_cfg.get("metric_claims") or []),
        required_paths=list(cvc_cfg.get("required_paths") or []),
        bundle_root=bundle_root,
        check_paths_on_disk=True,
    )

    diff_cfg = spec.get("diff_bloat") or {}
    g_diff = audit_diff_bloat(
        list(diff_cfg.get("pairs") or []),
        bundle_root=bundle_root,
        truncation_block_ratio=float(diff_cfg.get("truncation_block_ratio", 0.60)),
        similarity_warn_threshold=float(diff_cfg.get("similarity_warn_threshold", 0.50)),
        bloat_warn_ratio=float(diff_cfg.get("bloat_warn_ratio", 2.50)),
    )

    return _finalize_bundle(
        bundle_name=bundle_name,
        manifest_path=str(mpath),
        manifest_sha256=manifest_sha,
        gates=[g_doc, g_cit, g_sec, g_met, g_cvc, g_diff],
        fail_on_warn=fail_on_warn,
        ledger=ledger,
        ledger_out=ledger_out,
    )


def run_inline_bundle(
    payload: Mapping[str, Any],
    *,
    ledger: EvidenceLedger | None = None,
    ledger_out: str | Path | None = None,
    fail_on_warn: bool = False,
    scrubber: PIIScrubber | None = None,
) -> BundleReport:
    """Run all 6 gates strictly in memory from a JSON payload dict."""
    bundle_name = str(payload.get("bundle_name") or "inline-audit")
    manifest_sha = sha256_digest(payload)

    doc_cfg = payload.get("doc_integrity") or {}
    docs = list(doc_cfg.get("docs") or [])
    if not docs and payload.get("doc_text") is not None:
        docs = [
            {
                "label": "inline_doc.md",
                "content": str(payload["doc_text"]),
                "raw_text": str(payload.get("raw_text") or ""),
                "expected_pages": int(payload.get("expected_pages") or 0),
            }
        ]
    g_doc = audit_doc_integrity(docs, bundle_root=None)

    cit_cfg = payload.get("citation_grounding") or {}
    chunks = cit_cfg.get("chunks") or payload.get("sources") or {}
    claims = cit_cfg.get("claims") or payload.get("claims") or []
    g_cit = check_citation_grounding(list(claims), chunks)

    sec_cfg = payload.get("secret_pii_scan") or {}
    scan_targets = [
        {"name": str(t.get("name", "inline")), "content": str(t.get("content", ""))}
        for t in (sec_cfg.get("texts") or [])
    ]
    if not scan_targets and payload.get("scan_text") is not None:
        scan_targets = [{"name": "inline_text", "content": str(payload["scan_text"])}]
    elif not scan_targets and payload.get("readme_text") is not None:
        scan_targets = [{"name": "README.md", "content": str(payload["readme_text"])}]
    g_sec = scan_secrets_pii(scan_targets, bundle_root=None, scrubber=scrubber)

    met_spec = payload.get("metric_honesty") or payload.get("metrics") or {}
    g_met = audit_metric_honesty(met_spec if isinstance(met_spec, Mapping) else {})

    cvc_cfg = payload.get("claim_vs_code") or {}
    readmes = list(cvc_cfg.get("readmes") or [])
    if not readmes and payload.get("readme_text") is not None:
        readmes = [{"name": "README.md", "content": str(payload["readme_text"])}]
    artifact_data = cvc_cfg.get("artifact_data") or payload.get("evidence_json") or {}
    g_cvc = audit_claim_vs_code(
        readme_texts=readmes,
        artifact_data=artifact_data if isinstance(artifact_data, Mapping) else {},
        metric_claims=list(cvc_cfg.get("metric_claims") or []),
        required_paths=[],
        bundle_root=None,
        check_paths_on_disk=False,
    )

    diff_cfg = payload.get("diff_bloat") or {}
    pairs = list(diff_cfg.get("pairs") or [])
    if not pairs and (payload.get("v1_text") is not None or payload.get("v2_text") is not None):
        pairs = [
            {
                "label": "inline_diff",
                "v1_text": str(payload.get("v1_text") or ""),
                "v2_text": str(payload.get("v2_text") or ""),
            }
        ]
    g_diff = audit_diff_bloat(pairs, bundle_root=None)

    return _finalize_bundle(
        bundle_name=bundle_name,
        manifest_path="<inline>",
        manifest_sha256=manifest_sha,
        gates=[g_doc, g_cit, g_sec, g_met, g_cvc, g_diff],
        fail_on_warn=fail_on_warn,
        ledger=ledger,
        ledger_out=ledger_out,
    )


def _escape_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_markdown_certificate(report: BundleReport) -> str:
    """Render a PR-ready GitHub-flavored Markdown Proof Certificate for *report*."""
    s = report.summary
    badge = _BADGE_MAP.get(report.verdict, report.verdict)
    chain_state = "INTACT" if report.ledger_valid else "BROKEN"
    lines: list[str] = [
        f"# Singularity Truth 证据链证明书 — {badge}",
        "",
        f"> **Bundle**: `{report.bundle_name}` ｜ **总判决**: `{report.verdict}` ｜ "
        f"**通过门禁**: `{s['gates_verified']}/{s['gates_total']}` ｜ "
        f"**阻断项**: `{s['block_findings']}` ｜ **警告项**: `{s['warn_findings']}`",
        "",
        "| 字段 | 值 |",
        "| :--- | :--- |",
        f"| Manifest SHA-256 | `{report.manifest_sha256[:12]}` (`{report.manifest_sha256}`) |",
        f"| Ledger Head SHA-256 | `{report.ledger_head_hash[:12]}` (`{report.ledger_head_hash}`) |",
        f"| Hash-Chain 状态 | `{chain_state}` (`{len(report.ledger_entries)}` entries) |",
        f"| 门禁平均得分 | `{s['avg_score']:.1%}` |",
        f"| 签发时间 (UTC) | `{report.created_at}` |",
        "",
        "| Gate | 门禁名称 | 状态 | 得分 | 阻断 / 警告 | Evidence SHA-256 |",
        "| :--- | :--- | :---: | ---: | :---: | :--- |",
    ]
    for g in report.gates:
        lines.append(
            f"| `{g.gate}` | {_escape_md_cell(g.title)} | `{g.status}` | "
            f"{g.score:.1%} | {g.block_count} / {g.warn_count} | `{g.evidence_sha256[:12]}` |"
        )
    all_findings = [f for g in report.gates for f in g.findings]
    lines.extend(["", "## 拦截与告警明细", ""])
    if not all_findings:
        lines.append("六维门禁全部通过，零阻断、零警告，所有主张均已锚定 SHA-256 证据戳。")
    else:
        lines.extend(
            [
                "| Gate | 级别 | 代码 | 目标 | 说明 | 证据戳 |",
                "| :--- | :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in all_findings:
            loc = f"{f.target}:{f.line}" if f.line else f.target
            stamp = f"`{f.evidence_sha256[:10]}`" if f.evidence_sha256 else "-"
            lines.append(
                f"| `{f.gate}` | `{f.severity}` | `{f.code}` | "
                f"`{_escape_md_cell(loc)}` | {_escape_md_cell(f.message)} | {stamp} |"
            )
    lines.append("")
    return "\n".join(lines)


def simulate_ledger_tamper(
    ledger: EvidenceLedger,
    *,
    seq: int | None = None,
) -> dict[str, Any]:
    """Copy *ledger* into an isolated in-memory DB, flip 1 char, and verify detection."""
    entries = ledger.entries(limit=5000)
    if not entries:
        raise ValueError("Cannot simulate tampering on an empty ledger")
    target_idx = min(2, len(entries) - 1) if seq is None else next(
        (i for i, e in enumerate(entries) if int(e["seq"]) == int(seq)), 0
    )
    tmp_db = SingularityDB(":memory:")
    try:
        for idx, row in enumerate(entries):
            payload_json = str(row["payload_json"])
            if idx == target_idx:
                try:
                    parsed = json.loads(payload_json)
                    if isinstance(parsed, dict) and parsed:
                        if "verdict" in parsed:
                            orig = str(parsed["verdict"])
                            parsed["verdict"] = orig[:-1] + ("X" if orig[-1:] != "X" else "Y")
                        elif "status" in parsed:
                            orig = str(parsed["status"])
                            parsed["status"] = orig[:-1] + ("X" if orig[-1:] != "X" else "Y")
                        elif "bundle_name" in parsed:
                            parsed["bundle_name"] = str(parsed["bundle_name"]) + "-tampered"
                        else:
                            first_k = next(iter(parsed))
                            parsed[first_k] = f"{parsed[first_k]}!"
                        payload_json = json.dumps(
                            parsed, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
                        )
                    else:
                        payload_json = payload_json + " "
                except (ValueError, TypeError):
                    payload_json = payload_json + " "
            tmp_db.execute(
                """
                INSERT INTO evidence_ledger
                    (seq, kind, actor, payload_json, prev_hash, entry_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(row["seq"]),
                    str(row["kind"]),
                    str(row["actor"]),
                    payload_json,
                    str(row["prev_hash"]),
                    str(row["entry_hash"]),
                    float(row["created_at"]),
                ),
            )
        tmp_ledger = EvidenceLedger(tmp_db)
        result = tmp_ledger.verify_chain()
        result["tampered_seq"] = int(entries[target_idx]["seq"])
        return result
    finally:
        tmp_db.close()


class TruthGate:
    """High-level facade wired into ``SingularityContext``, HTTP gateway, and MCP tools."""

    def __init__(
        self,
        db: SingularityDB | None = None,
        *,
        ledger: EvidenceLedger | None = None,
        scrubber: PIIScrubber | None = None,
        strict_id_checksum: bool = False,
        strict_luhn: bool = False,
    ) -> None:
        self.db = db
        self.ledger = ledger if ledger is not None else (EvidenceLedger(db) if db is not None else None)
        self.scrubber = scrubber or PIIScrubber(
            strict_id_checksum=strict_id_checksum,
            strict_luhn=strict_luhn,
        )

    def run_bundle(
        self,
        manifest: str | Path | Mapping[str, Any],
        *,
        fail_on_warn: bool = False,
        ledger_out: str | Path | None = None,
    ) -> BundleReport:
        return run_bundle(
            manifest,
            ledger=self.ledger,
            ledger_out=ledger_out,
            fail_on_warn=fail_on_warn,
            scrubber=self.scrubber,
        )

    def run_inline(
        self,
        payload: Mapping[str, Any],
        *,
        fail_on_warn: bool = False,
    ) -> BundleReport:
        return run_inline_bundle(
            payload,
            ledger=self.ledger,
            fail_on_warn=fail_on_warn,
            scrubber=self.scrubber,
        )

    def audit_honest(self) -> BundleReport:
        return self.run_inline(honest_bundle())

    def audit_slop(self) -> BundleReport:
        return self.run_inline(poisoned_slop_bundle())

    def verify_ledger(self) -> dict[str, Any]:
        if self.ledger is None:
            return {"valid": True, "count": 0, "head_hash": GENESIS_HASH, "broken_seq": None, "reason": "no_ledger_attached", "errors": []}
        return self.ledger.verify_chain()

    def ledger_entries(self, *, kind: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        if self.ledger is None:
            return []
        return self.ledger.entries(kind=kind, limit=limit)

    def simulate_tamper(self, *, seq: int | None = None) -> dict[str, Any]:
        if self.ledger is None:
            raise ValueError("No EvidenceLedger attached to TruthGate")
        return simulate_ledger_tamper(self.ledger, seq=seq)
