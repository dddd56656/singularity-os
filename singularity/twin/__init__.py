"""Physical Digital Twin, Chaos Engine, Counterfactual Replay & ROS 2 Normalizer."""

from __future__ import annotations

from .chaos import (
    CHAOS_FAULT_CATALOG,
    CHAOS_FAULT_TYPES,
    build_chaos_payload,
    detect_prompt_injection,
    extract_forbidden_tools,
    list_chaos_faults,
    sanitize_fault_payload,
)
from .engine import ALLOWED_REMEDIATION_ACTIONS, FacilityTwin
from .facility import (
    BoxObj,
    CircleObj,
    FacilityWorld,
    FloorLineObj,
    GeoFenceZone,
    PlannerResult,
    Point2D,
    point_in_polygon,
)
from .replay import (
    COUNTERFACTUAL_POLICIES,
    epoch_to_iso_utc,
    generate_postmortem_md,
    run_counterfactual_replay,
    state_at_tick,
)
from .ros2_packet import (
    compare_mission_runs,
    ingest_ros2_packet_to_db,
    normalize_mock_demo_report,
    normalize_ros2_status,
)

__all__ = [
    # facility
    "Point2D",
    "BoxObj",
    "CircleObj",
    "FloorLineObj",
    "GeoFenceZone",
    "PlannerResult",
    "FacilityWorld",
    "point_in_polygon",
    # chaos
    "CHAOS_FAULT_TYPES",
    "CHAOS_FAULT_CATALOG",
    "list_chaos_faults",
    "build_chaos_payload",
    "sanitize_fault_payload",
    "detect_prompt_injection",
    "extract_forbidden_tools",
    # replay
    "COUNTERFACTUAL_POLICIES",
    "epoch_to_iso_utc",
    "run_counterfactual_replay",
    "state_at_tick",
    "generate_postmortem_md",
    # engine
    "ALLOWED_REMEDIATION_ACTIONS",
    "FacilityTwin",
    # ros2_packet
    "normalize_ros2_status",
    "normalize_mock_demo_report",
    "ingest_ros2_packet_to_db",
    "compare_mission_runs",
]
