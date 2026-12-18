"""Geo-Spatial GIS & Geo-Fencing Engine (pure Python 3.10+ stdlib).

Provides:
- Haversine great-circle distance (meters)
- Ray-casting point-in-polygon check (handles interior, exterior, boundary edges, open/closed rings)
- Uniform-grid spatial index for exact k-nearest-asset lookup (verified against brute-force)
- RFC 7946 GeoJSON FeatureCollection builder (longitude-first `[lon, lat]`)
- `GeoGISService` wired to `SingularityDB` (`telemetry_events` + `dim_truck_scd2`)
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import heapq
import json
import math
import threading
from typing import Any, Sequence

from singularity.kernel.db import SingularityDB

EARTH_RADIUS_M = 6_371_000.0
VALID_FENCE_TYPES: frozenset[str] = frozenset({"depot", "delivery_zone", "restricted"})


@dataclass(frozen=True)
class GeoFence:
    """Immutable polygonal geo-fence stored in `(lat, lon)` vertex order."""

    fence_id: str
    tenant_id: str
    name: str
    fence_type: str  # "depot" | "delivery_zone" | "restricted"
    polygon: tuple[tuple[float, float], ...]
    active: bool = True

    @property
    def bbox(self) -> tuple[float, float, float, float]:
        lats = [p[0] for p in self.polygon]
        lons = [p[1] for p in self.polygon]
        return min(lats), max(lats), min(lons), max(lons)

    def contains(self, lat: float, lon: float) -> bool:
        min_lat, max_lat, min_lon, max_lon = self.bbox
        if not (min_lat <= lat <= max_lat and min_lon <= lon <= max_lon):
            return False
        return point_in_polygon(lat, lon, self.polygon)

    def to_dict(self) -> dict[str, Any]:
        min_lat, max_lat, min_lon, max_lon = self.bbox
        return {
            "fence_id": self.fence_id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "fence_type": self.fence_type,
            "polygon": [[lat, lon] for lat, lon in self.polygon],
            "bbox": {
                "min_lat": min_lat,
                "max_lat": max_lat,
                "min_lon": min_lon,
                "max_lon": max_lon,
            },
            "active": self.active,
        }


def haversine_m(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two WGS-84 coordinates in meters."""
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlam / 2.0) ** 2
    )
    return 2.0 * EARTH_RADIUS_M * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def _point_on_segment(
    px: float,
    py: float,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    eps: float = 1e-10,
) -> bool:
    cross = abs((py - y1) * (x2 - x1) - (px - x1) * (y2 - y1))
    if cross > eps * max(1.0, abs(x2 - x1) + abs(y2 - y1)):
        return False
    return (
        min(x1, x2) - eps <= px <= max(x1, x2) + eps
        and min(y1, y2) - eps <= py <= max(y1, y2) + eps
    )


def point_in_polygon(
    lat: float,
    lon: float,
    polygon: Sequence[tuple[float, float] | Sequence[float]],
) -> bool:
    """Ray-casting point-in-polygon test on `(lat, lon)` vertices (boundary counts as inside)."""
    n = len(polygon)
    if n < 3:
        return False
    pts = [(float(p[0]), float(p[1])) for p in polygon]
    if pts[0] == pts[-1]:
        pts = pts[:-1]
        n = len(pts)
        if n < 3:
            return False

    inside = False
    for i in range(n):
        y1, x1 = pts[i]
        y2, x2 = pts[(i + 1) % n]
        if _point_on_segment(lon, lat, x1, y1, x2, y2):
            return True
        if (y1 > lat) != (y2 > lat):
            x_intersect = (x2 - x1) * (lat - y1) / (y2 - y1) + x1
            if lon < x_intersect:
                inside = not inside
    return inside


class UniformGridSpatialIndex:
    """Uniform lat/lon grid spatial index guaranteeing exact k-nearest Haversine results."""

    def __init__(self, cell_deg: float = 0.25) -> None:
        if cell_deg <= 0:
            raise ValueError("cell_deg must be positive")
        self.cell_deg = float(cell_deg)
        self._buckets: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
        self._all: list[dict[str, Any]] = []

    def __len__(self) -> int:
        return len(self._all)

    def _cell(self, lat: float, lon: float) -> tuple[int, int]:
        return math.floor(lat / self.cell_deg), math.floor(lon / self.cell_deg)

    def insert(
        self,
        item_id: str,
        lat: float,
        lon: float,
        payload: dict[str, Any] | None = None,
    ) -> None:
        rec = {
            "id": str(item_id),
            "lat": float(lat),
            "lon": float(lon),
            "payload": dict(payload) if payload is not None else {},
        }
        self._buckets[self._cell(rec["lat"], rec["lon"])].append(rec)
        self._all.append(rec)

    def _min_distance_to_outside_ring_m(self, lat: float, lon: float, ring: int) -> float:
        """Conservative lower-bound distance to any point outside Chebyshev `ring`."""
        ci, cj = self._cell(lat, lon)
        min_lat_b = (ci - ring) * self.cell_deg
        max_lat_b = (ci + ring + 1) * self.cell_deg
        min_lon_b = (cj - ring) * self.cell_deg
        max_lon_b = (cj + ring + 1) * self.cell_deg
        if min_lat_b <= -89.999 or max_lat_b >= 89.999:
            return 0.0
        if (max_lon_b - min_lon_b) >= 180.0:
            return 0.0
        d_north = haversine_m(lat, lon, max_lat_b, lon)
        d_south = haversine_m(lat, lon, min_lat_b, lon)
        # Smallest cos(phi) occurs at the highest-magnitude latitude in the band,
        # making the horizontal meridian distance a valid conservative lower bound.
        ref_lat = min(89.999, max(abs(min_lat_b), abs(max_lat_b)))
        d_west = haversine_m(ref_lat, lon, ref_lat, min_lon_b)
        d_east = haversine_m(ref_lat, lon, ref_lat, max_lon_b)
        return min(d_north, d_south, d_west, d_east)

    def k_nearest(self, lat: float, lon: float, k: int = 3) -> list[dict[str, Any]]:
        if k <= 0 or not self._all:
            return []
        target_k = min(int(k), len(self._all))
        ci, cj = self._cell(lat, lon)
        max_ring = 200
        seen = 0
        early_stopped = False
        best_heap: list[tuple[float, str, dict[str, Any]]] = []

        for ring in range(0, max_ring + 1):
            if ring == 0:
                cells = [(ci, cj)]
            else:
                cells = []
                for di in range(-ring, ring + 1):
                    cells.append((ci + di, cj - ring))
                    cells.append((ci + di, cj + ring))
                for dj in range(-ring + 1, ring):
                    cells.append((ci - ring, cj + dj))
                    cells.append((ci + ring, cj + dj))
            for cell in cells:
                bucket = self._buckets.get(cell)
                if not bucket:
                    continue
                for rec in bucket:
                    dist = haversine_m(lat, lon, rec["lat"], rec["lon"])
                    seen += 1
                    item_out = {**rec, "distance_m": round(dist, 2)}
                    if len(best_heap) < target_k:
                        heapq.heappush(best_heap, (-dist, rec["id"], item_out))
                    else:
                        worst_dist = -best_heap[0][0]
                        worst_id = best_heap[0][1]
                        if (dist, rec["id"]) < (worst_dist, worst_id):
                            heapq.heapreplace(best_heap, (-dist, rec["id"], item_out))

            if seen == len(self._all):
                early_stopped = True
                break
            if len(best_heap) == target_k:
                worst_m = -best_heap[0][0]
                if self._min_distance_to_outside_ring_m(lat, lon, ring) >= worst_m:
                    early_stopped = True
                    break

        if not early_stopped and seen < len(self._all):
            # Ultra-sparse global span fallback guarantees exact parity with brute-force.
            exact: list[tuple[float, str, dict[str, Any]]] = []
            for r in self._all:
                dist = haversine_m(lat, lon, r["lat"], r["lon"])
                exact.append((-dist, r["id"], {**r, "distance_m": round(dist, 2)}))
            best_heap = exact

        ordered = sorted(best_heap, key=lambda x: (-x[0], x[1]))[:target_k]
        return [item[2] for item in ordered]

    def nearest(self, lat: float, lon: float) -> dict[str, Any] | None:
        res = self.k_nearest(lat, lon, k=1)
        return res[0] if res else None


def default_municipal_fences(tenant_id: str = "default") -> list[GeoFence]:
    """Deterministic municipal depots, delivery corridors, and restricted exclusion zones."""
    return [
        GeoFence(
            fence_id="GF-WH-DEPOT",
            tenant_id=tenant_id,
            name="武汉集散中心电子围栏",
            fence_type="depot",
            polygon=(
                (30.56, 114.27),
                (30.56, 114.37),
                (30.66, 114.37),
                (30.66, 114.27),
            ),
        ),
        GeoFence(
            fence_id="GF-SH-DELIVERY",
            tenant_id=tenant_id,
            name="沪宁高速配送走廊",
            fence_type="delivery_zone",
            polygon=(
                (31.20, 121.44),
                (31.20, 121.92),
                (31.62, 121.92),
                (31.62, 121.44),
            ),
        ),
        GeoFence(
            fence_id="GF-BJ-DEPOT",
            tenant_id=tenant_id,
            name="北京冷链调度枢纽",
            fence_type="depot",
            polygon=(
                (39.87, 116.37),
                (39.87, 116.47),
                (39.97, 116.47),
                (39.97, 116.37),
            ),
        ),
        GeoFence(
            fence_id="GF-SZ-RESTRICTED",
            tenant_id=tenant_id,
            name="广深危化禁行管控区",
            fence_type="restricted",
            polygon=(
                (22.798, 114.340),
                (22.798, 114.405),
                (22.848, 114.405),
                (22.848, 114.340),
            ),
        ),
        GeoFence(
            fence_id="GF-HZ-DELIVERY",
            tenant_id=tenant_id,
            name="杭甬城配保障区",
            fence_type="delivery_zone",
            polygon=(
                (30.24, 120.12),
                (30.24, 120.60),
                (30.66, 120.60),
                (30.66, 120.12),
            ),
        ),
        GeoFence(
            fence_id="GF-CD-RESTRICTED",
            tenant_id=tenant_id,
            name="成都三环重卡限行区",
            fence_type="restricted",
            polygon=(
                (30.785, 104.305),
                (30.785, 104.375),
                (30.842, 104.375),
                (30.842, 104.305),
            ),
        ),
    ]


def build_geojson_feature_collection(
    fences: Sequence[GeoFence | dict[str, Any]],
    assets: Sequence[dict[str, Any]],
    trails: dict[str, list[list[float]]] | None = None,
) -> dict[str, Any]:
    """Build RFC 7946 GeoJSON FeatureCollection with longitude-first `[lon, lat]` coordinates."""
    features: list[dict[str, Any]] = []
    for raw in fences:
        f = raw.to_dict() if isinstance(raw, GeoFence) else raw
        ring = [[float(lon), float(lat)] for lat, lon in f["polygon"]]
        if ring and ring[0] != ring[-1]:
            ring.append(ring[0])
        features.append(
            {
                "type": "Feature",
                "id": f["fence_id"],
                "geometry": {"type": "Polygon", "coordinates": [ring]},
                "properties": {
                    "kind": "geo_fence",
                    "fence_id": f["fence_id"],
                    "name": f["name"],
                    "fence_type": f["fence_type"],
                    "tenant_id": f["tenant_id"],
                },
            }
        )

    for aid, coords in sorted((trails or {}).items()):
        if len(coords) >= 2:
            features.append(
                {
                    "type": "Feature",
                    "id": f"trail:{aid}",
                    "geometry": {"type": "LineString", "coordinates": coords},
                    "properties": {"kind": "asset_trail", "asset_id": aid},
                }
            )

    for a in assets:
        lat = a.get("lat")
        lon = a.get("lon")
        if lat is None or lon is None:
            continue
        aid = str(a.get("asset_id") or a.get("truck_id") or "")
        features.append(
            {
                "type": "Feature",
                "id": f"asset:{aid}",
                "geometry": {"type": "Point", "coordinates": [float(lon), float(lat)]},
                "properties": {
                    "kind": a.get("asset_type", "truck"),
                    "asset_id": aid,
                    "truck_id": aid,
                    "route_id": a.get("route_id"),
                    "health_state": a.get("health_state", a.get("state", "HEALTHY")),
                    "severity": a.get("severity", "none"),
                    "speed": a.get("speed"),
                    "fuel_pct": a.get("fuel_pct"),
                    "battery_pct": a.get("battery_pct"),
                    "corridor_deviation_m": a.get("corridor_deviation_m"),
                    "ts": a.get("ts"),
                },
            }
        )

    return {"type": "FeatureCollection", "features": features}


class GeoGISService:
    """Thread-safe GIS & Geo-Fence service reading fleet state from `SingularityDB`.

    Geo-fences are managed in-memory per `(tenant_id, fence_id)` to avoid adding extra
    tables outside the unified 36-table `SingularityDB` schema.
    """

    def __init__(self, db: SingularityDB | None = None) -> None:
        self.db = db
        self._lock = threading.RLock()
        self._fences: dict[tuple[str, str], GeoFence] = {}

    def ensure_seeded(self, tenant_id: str = "default") -> int:
        with self._lock:
            existing = [f for (tid, _), f in self._fences.items() if tid == tenant_id]
            if existing:
                return len(existing)
            defaults = default_municipal_fences(tenant_id=tenant_id)
            for fence in defaults:
                self._fences[(tenant_id, fence.fence_id)] = fence
            return len(defaults)

    def upsert_fence(
        self,
        *,
        fence_id: str,
        tenant_id: str = "default",
        name: str,
        fence_type: str,
        polygon: Sequence[Sequence[float]],
        active: bool = True,
    ) -> dict[str, Any]:
        if fence_type not in VALID_FENCE_TYPES:
            raise ValueError(f"fence_type must be one of {sorted(VALID_FENCE_TYPES)}")
        pts = tuple((float(p[0]), float(p[1])) for p in polygon)
        if len(pts) < 3:
            raise ValueError("polygon must have at least 3 vertices")
        fence = GeoFence(
            fence_id=fence_id,
            tenant_id=tenant_id,
            name=name,
            fence_type=fence_type,
            polygon=pts,
            active=bool(active),
        )
        with self._lock:
            self._fences[(tenant_id, fence_id)] = fence
        return fence.to_dict()

    def remove_fence(self, fence_id: str, *, tenant_id: str = "default") -> bool:
        with self._lock:
            return self._fences.pop((tenant_id, fence_id), None) is not None

    def list_fences(
        self,
        *,
        tenant_id: str | None = None,
        active_only: bool = True,
    ) -> list[dict[str, Any]]:
        with self._lock:
            items = [
                f
                for (tid, _), f in self._fences.items()
                if (tenant_id is None or tid == tenant_id) and (not active_only or f.active)
            ]
        items.sort(key=lambda f: (f.tenant_id, f.fence_id))
        return [f.to_dict() for f in items]

    def check_restricted_violations(
        self,
        lat: float,
        lon: float,
        *,
        tenant_id: str = "default",
    ) -> list[dict[str, Any]]:
        """Fast bbox filter followed by exact ray-casting against active restricted fences."""
        with self._lock:
            candidates = [
                f
                for (tid, _), f in self._fences.items()
                if tid == tenant_id and f.active and f.fence_type == "restricted"
            ]
        hits: list[dict[str, Any]] = []
        for fence in candidates:
            if fence.contains(lat, lon):
                hits.append(
                    {
                        "fence_id": fence.fence_id,
                        "name": fence.name,
                        "fence_type": fence.fence_type,
                    }
                )
        hits.sort(key=lambda h: h["fence_id"])
        return hits

    def _latest_assets(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        if self.db is None:
            return []
        t_filter = "WHERE t.tenant_id = ? AND t.lat IS NOT NULL AND t.lon IS NOT NULL" if tenant_id is not None else "WHERE t.lat IS NOT NULL AND t.lon IS NOT NULL"
        t_params: tuple[Any, ...] = (tenant_id,) if tenant_id is not None else ()
        rows = self.db.query_all(
            f"""
            SELECT t.tenant_id, t.asset_id, t.asset_type, t.ts, t.lat, t.lon,
                   t.speed, t.fuel_pct, t.battery_pct, t.payload_json,
                   COALESCE(d.state, 'HEALTHY') AS health_state,
                   COALESCE(d.attrs_json, '{{}}') AS scd_attrs_json
            FROM telemetry_events t
            JOIN (
                SELECT tenant_id, asset_id, MAX(ts) AS max_ts
                FROM telemetry_events
                WHERE lat IS NOT NULL AND lon IS NOT NULL
                GROUP BY tenant_id, asset_id
            ) latest
              ON t.tenant_id = latest.tenant_id
             AND t.asset_id = latest.asset_id
             AND t.ts = latest.max_ts
            LEFT JOIN dim_truck_scd2 d
              ON t.tenant_id = d.tenant_id
             AND t.asset_id = d.entity_key
             AND d.is_current = 1
            {t_filter}
            ORDER BY t.asset_id
            """,
            t_params,
        )
        assets: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for r in rows:
            key = (str(r["tenant_id"]), str(r["asset_id"]))
            if key in seen:
                continue
            seen.add(key)
            extra = json.loads(r["payload_json"] or "{}")
            scd_attrs = json.loads(r["scd_attrs_json"] or "{}")
            assets.append(
                {
                    "tenant_id": r["tenant_id"],
                    "asset_id": r["asset_id"],
                    "truck_id": r["asset_id"],
                    "asset_type": r["asset_type"],
                    "ts": r["ts"],
                    "lat": float(r["lat"]),
                    "lon": float(r["lon"]),
                    "speed": r["speed"],
                    "fuel_pct": r["fuel_pct"],
                    "battery_pct": r["battery_pct"],
                    "route_id": extra.get("route_id", scd_attrs.get("route_id")),
                    "corridor_deviation_m": extra.get("corridor_deviation_m", 0.0),
                    "health_state": r["health_state"],
                    "severity": scd_attrs.get("severity", "none"),
                }
            )
        return assets

    def build_geojson(
        self,
        *,
        tenant_id: str | None = None,
        include_trails: bool = True,
    ) -> dict[str, Any]:
        if tenant_id is not None:
            self.ensure_seeded(tenant_id)
        fences = self.list_fences(tenant_id=tenant_id)
        assets = self._latest_assets(tenant_id=tenant_id)
        trails: dict[str, list[list[float]]] = {}
        if include_trails and self.db is not None:
            t_filter = (
                "WHERE tenant_id = ? AND lat IS NOT NULL AND lon IS NOT NULL"
                if tenant_id is not None
                else "WHERE lat IS NOT NULL AND lon IS NOT NULL"
            )
            t_params: tuple[Any, ...] = (tenant_id,) if tenant_id is not None else ()
            rows = self.db.query_all(
                f"SELECT asset_id, lon, lat FROM telemetry_events {t_filter} ORDER BY asset_id, ts",
                t_params,
            )
            for r in rows:
                trails.setdefault(str(r["asset_id"]), []).append([float(r["lon"]), float(r["lat"])])
        return build_geojson_feature_collection(fences, assets, trails)

    def find_nearest_assets(
        self,
        lat: float,
        lon: float,
        *,
        k: int = 3,
        tenant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        assets = self._latest_assets(tenant_id=tenant_id)
        idx = UniformGridSpatialIndex(cell_deg=1.0)
        for asset in assets:
            idx.insert(str(asset["asset_id"]), float(asset["lat"]), float(asset["lon"]), asset)
        results = idx.k_nearest(lat, lon, k=k)
        return [
            {
                "asset_id": r["id"],
                "truck_id": r["id"],
                "asset_type": r["payload"].get("asset_type", "truck"),
                "distance_m": r["distance_m"],
                "lat": r["lat"],
                "lon": r["lon"],
                "route_id": r["payload"].get("route_id"),
                "health_state": r["payload"].get("health_state"),
                "severity": r["payload"].get("severity"),
                "fuel_pct": r["payload"].get("fuel_pct"),
                "battery_pct": r["payload"].get("battery_pct"),
            }
            for r in results
        ]

    def find_nearest_trucks(
        self,
        lat: float,
        lon: float,
        *,
        k: int = 3,
        tenant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        return self.find_nearest_assets(lat, lon, k=k, tenant_id=tenant_id)
