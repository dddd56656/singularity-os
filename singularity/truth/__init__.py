"""Self-verifying anti-hallucination, evidence-gate, and site-export package."""

from __future__ import annotations

from .fixtures import (
    build_minimal_valid_pptx_bytes,
    honest_bundle,
    honest_bundle_files,
    materialize_bundle,
    poisoned_slop_bundle,
    poisoned_slop_bundle_files,
    sample_self_certify_snapshot,
)
from .gates import (
    GATE_ORDER,
    GATE_TITLES,
    BundleReport,
    Finding,
    GateResult,
    TruthGate,
    audit_claim_vs_code,
    audit_diff_bloat,
    audit_doc_integrity,
    audit_metric_honesty,
    check_citation_grounding,
    render_markdown_certificate,
    resolve_inside_bundle,
    run_bundle,
    run_inline_bundle,
    scan_lines_with_fence_state,
    scan_secrets_pii,
    sha256_digest,
    sha256_file,
    simulate_ledger_tamper,
)
from .self_certify import (
    DEFAULT_ALLOWED_ACTIONS,
    SelfCertificate,
    render_self_certificate_md,
    self_certify_snapshot,
    validate_pptx_archive,
)
from .site_export import (
    assert_zero_cdn,
    export_knowledge_site,
    export_report_html,
    render_markdown_html,
)

__all__ = [
    # gates
    "GATE_ORDER",
    "GATE_TITLES",
    "BundleReport",
    "Finding",
    "GateResult",
    "TruthGate",
    "audit_claim_vs_code",
    "audit_diff_bloat",
    "audit_doc_integrity",
    "audit_metric_honesty",
    "check_citation_grounding",
    "render_markdown_certificate",
    "resolve_inside_bundle",
    "run_bundle",
    "run_inline_bundle",
    "scan_lines_with_fence_state",
    "scan_secrets_pii",
    "sha256_digest",
    "sha256_file",
    "simulate_ledger_tamper",
    # self_certify
    "DEFAULT_ALLOWED_ACTIONS",
    "SelfCertificate",
    "render_self_certificate_md",
    "self_certify_snapshot",
    "validate_pptx_archive",
    # site_export
    "assert_zero_cdn",
    "export_knowledge_site",
    "export_report_html",
    "render_markdown_html",
    # fixtures
    "build_minimal_valid_pptx_bytes",
    "honest_bundle",
    "honest_bundle_files",
    "materialize_bundle",
    "poisoned_slop_bundle",
    "poisoned_slop_bundle_files",
    "sample_self_certify_snapshot",
]
