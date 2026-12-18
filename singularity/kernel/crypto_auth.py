"""Pure-stdlib authentication, multi-tenant RBAC, JWT, and webhook signing primitives.

Provides:
- Salted ``PBKDF2-HMAC-SHA256`` password hashing with constant-time comparison.
- Strict ``HS256`` JWT encode/decode rejecting ``alg=none``, tampering, expiry,
  future ``nbf``, issuer mismatch, wrong ``typ``, non-finite timestamps, and revoked ``jti``.
- ``AuthService(db)`` backed by ``SingularityDB`` with refresh-token rotation and
  replay-triggered session-family revocation committed before raising ``TokenRevokedError``.
- HMAC-SHA256 & Feishu v2 (custom bot + event callback) webhook sign/verify + anti-replay cache.
- 7-role multi-tenant RBAC (``platform_admin``, ``tenant_admin``, ``dept_operator``,
  ``analyst``, ``sync_worker``, ``viewer``, ``external_client``).
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import secrets
import sqlite3
import threading
import time
from typing import Any

from .db import SingularityDB
from .outbox import AuditLog

DEFAULT_PBKDF2_ITERATIONS = 120_000
DEFAULT_ACCESS_TTL_SECONDS = 900
DEFAULT_REFRESH_TTL_SECONDS = 7 * 24 * 3600
DEFAULT_ISSUER = "singularity-os"

ALL_ROLES: tuple[str, ...] = (
    "platform_admin",
    "tenant_admin",
    "dept_operator",
    "analyst",
    "sync_worker",
    "viewer",
    "external_client",
)

DEFAULT_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "platform_admin": frozenset({"*"}),
    "tenant_admin": frozenset(
        {
            "twin:read", "twin:write", "twin:inject", "twin:replay",
            "telemetry:read", "telemetry:ingest", "alerts:read", "alerts:ack",
            "orders:read", "orders:write", "orders:transition", "orders:cancel",
            "inventory:read", "inventory:write", "saga:run", "recsys:read", "recsys:eval",
            "outbox:read", "outbox:write", "outbox:dispatch", "outbox:replay",
            "scd2:read", "scd2:write", "scd2:audit", "gis:read",
            "brain:read", "brain:write", "brain:run", "brain:ingest",
            "truth:read", "truth:audit", "ledger:read", "ledger:verify",
            "mcp:read", "mcp:call", "audit:read", "metrics:read", "auth:admin",
        }
    ),
    "dept_operator": frozenset(
        {
            "twin:read", "twin:write", "twin:inject", "twin:replay",
            "telemetry:read", "telemetry:ingest", "alerts:read", "alerts:ack",
            "orders:read", "orders:write", "orders:transition",
            "inventory:read", "saga:run", "recsys:read",
            "outbox:read", "outbox:write", "outbox:dispatch", "outbox:replay",
            "scd2:read", "scd2:write", "gis:read",
            "brain:read", "brain:run", "brain:ingest",
            "truth:read", "truth:audit", "ledger:read",
            "mcp:read", "mcp:call",
        }
    ),
    "analyst": frozenset(
        {
            "twin:read", "twin:replay", "telemetry:read", "alerts:read",
            "orders:read", "inventory:read", "recsys:read", "recsys:eval",
            "scd2:read", "scd2:audit", "gis:read", "brain:read",
            "truth:read", "truth:audit", "ledger:read", "ledger:verify",
            "mcp:read", "audit:read", "metrics:read",
        }
    ),
    "sync_worker": frozenset(
        {
            "telemetry:ingest", "outbox:read", "outbox:write", "outbox:dispatch",
            "brain:ingest", "scd2:write",
        }
    ),
    "viewer": frozenset(
        {
            "twin:read", "telemetry:read", "alerts:read", "orders:read",
            "inventory:read", "recsys:read", "outbox:read", "scd2:read",
            "gis:read", "brain:read", "truth:read", "ledger:read",
            "mcp:read", "metrics:read",
        }
    ),
    "external_client": frozenset({"external:read", "gis:read"}),
}


class AuthError(Exception):
    """Base authentication/authorization error."""


class AuthenticationError(AuthError):
    """Invalid credentials or inactive account."""


class InvalidTokenError(AuthError):
    """Malformed, wrongly signed, unsupported alg, wrong-type, or wrong-issuer JWT."""


class TokenExpiredError(InvalidTokenError):
    """JWT ``exp`` claim is in the past."""


class TokenRevokedError(InvalidTokenError):
    """JWT ``jti`` is revoked or refresh-token replay triggered family revocation."""


class AuthorizationError(AuthError):
    """Authenticated principal lacks required permission or tenant/department scope."""


@dataclass(frozen=True)
class TokenPair:
    """Issued access + refresh token pair and safe user profile."""

    access_token: str
    refresh_token: str
    expires_in: int
    refresh_expires_in: int
    family_id: str
    user: dict[str, Any]
    token_type: str = "Bearer"

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_type": self.token_type,
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "expires_in": self.expires_in,
            "refresh_expires_in": self.refresh_expires_in,
            "family_id": self.family_id,
            "user": self.user,
        }


@dataclass(frozen=True)
class AccessDecision:
    """Structured RBAC policy evaluation outcome."""

    allowed: bool
    reason: str
    required_permission: str


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not segment:
        raise InvalidTokenError("Empty base64url segment")
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise InvalidTokenError("Invalid base64url encoding") from exc


def hash_password(password: str, *, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> str:
    """Hash ``password`` with salted ``PBKDF2-HMAC-SHA256``."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    if iterations < 10_000:
        raise ValueError("PBKDF2 iterations must be >= 10000")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${b64url_encode(salt)}${b64url_encode(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify ``password`` against a ``pbkdf2_sha256$...`` hash in constant time."""
    if not isinstance(password, str) or not isinstance(encoded, str):
        return False
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        if iterations < 1:
            return False
        salt = b64url_decode(parts[2])
        expected = b64url_decode(parts[3])
    except (ValueError, InvalidTokenError):
        return False
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, expected)


def _sign_hs256(signing_input: bytes, secret: str) -> str:
    if not isinstance(secret, str) or len(secret) < 16:
        raise ValueError("JWT signing secret must be at least 16 characters")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return b64url_encode(sig)


def encode_jwt(payload: Mapping[str, Any], secret: str) -> str:
    """Encode an ``HS256`` JWT."""
    if not isinstance(payload, Mapping):
        raise ValueError("JWT payload must be a mapping")
    header = {"alg": "HS256", "typ": "JWT"}
    header_b64 = b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_b64 = b64url_encode(
        json.dumps(
            dict(payload),
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    return f"{header_b64}.{payload_b64}.{_sign_hs256(signing_input, secret)}"


def _reject_non_finite(token: str) -> Any:
    raise InvalidTokenError(f"Non-finite JSON constant in JWT: {token}")


def decode_jwt(
    token: str,
    secret: str,
    *,
    now: float | None = None,
    expected_type: str | None = None,
    issuer: str | None = None,
    revoked_checker: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """Decode and strictly verify an ``HS256`` JWT."""
    if not isinstance(token, str):
        raise InvalidTokenError("Token must be a string")
    parts = token.split(".")
    if len(parts) != 3:
        raise InvalidTokenError("JWT must have exactly 3 segments")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"), parse_constant=_reject_non_finite)
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"), parse_constant=_reject_non_finite)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidTokenError("Malformed JWT JSON") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise InvalidTokenError("JWT header and payload must be JSON objects")
    if header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise InvalidTokenError("Unsupported JWT algorithm or type (only HS256/JWT accepted)")

    try:
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    except UnicodeEncodeError as exc:
        raise InvalidTokenError("Non-ASCII characters in JWT segments") from exc

    expected_sig = _sign_hs256(signing_input, secret)
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise InvalidTokenError("Invalid JWT signature")

    current_time = time.time() if now is None else float(now)
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool) or not math.isfinite(float(exp)):
        raise InvalidTokenError("JWT missing finite numeric exp claim")
    if current_time >= float(exp):
        raise TokenExpiredError("JWT has expired")

    nbf = payload.get("nbf")
    if nbf is not None:
        if not isinstance(nbf, (int, float)) or isinstance(nbf, bool) or not math.isfinite(float(nbf)):
            raise InvalidTokenError("JWT has non-finite or non-numeric nbf claim")
        if current_time < float(nbf):
            raise InvalidTokenError("JWT is not yet valid")

    if issuer is not None and payload.get("iss") != issuer:
        raise InvalidTokenError("JWT issuer mismatch")
    if expected_type is not None and payload.get("typ") != expected_type:
        raise InvalidTokenError(f"Expected token type '{expected_type}'")

    if revoked_checker is not None:
        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti:
            raise InvalidTokenError("JWT missing jti claim required for revocation check")
        if revoked_checker(jti):
            raise TokenRevokedError("JWT has been revoked")

    return payload


def _permission_matches(granted: str, required: str) -> bool:
    if granted == "*" or granted == required:
        return True
    if granted.endswith(":*"):
        return required.startswith(granted[:-1])
    return False


def expand_permissions(
    roles: Iterable[str],
    role_matrix: Mapping[str, Iterable[str]] | None = None,
) -> set[str]:
    matrix: Mapping[str, Iterable[str]] = DEFAULT_ROLE_PERMISSIONS if role_matrix is None else role_matrix
    perms: set[str] = set()
    for role in roles:
        perms.update(matrix.get(role, ()))
    return perms


def evaluate_access(
    roles: Iterable[str],
    permission: str,
    *,
    role_matrix: Mapping[str, Iterable[str]] | None = None,
    user_tenant: str | None = None,
    target_tenant: str | None = None,
    user_department: str | None = None,
    target_department: str | None = None,
    enforce_department: bool = False,
) -> AccessDecision:
    """Evaluate multi-tenant RBAC access returning an explicit ``AccessDecision``."""
    perms = expand_permissions(roles, role_matrix)

    if target_tenant is not None and user_tenant is not None and target_tenant != user_tenant:
        if not any(_permission_matches(p, "tenant:cross") for p in perms):
            return AccessDecision(False, "cross_tenant_denied", permission)

    if (
        enforce_department
        and target_department is not None
        and user_department is not None
        and target_department != user_department
    ):
        has_override = any(
            _permission_matches(p, "auth:admin") or _permission_matches(p, "tenant:cross")
            for p in perms
        )
        if not has_override:
            return AccessDecision(False, "cross_department_denied", permission)

    if any(_permission_matches(p, permission) for p in perms):
        return AccessDecision(True, "allowed", permission)
    return AccessDecision(False, "missing_permission", permission)


def has_permission(
    roles: Iterable[str],
    permission: str,
    *,
    role_matrix: Mapping[str, Iterable[str]] | None = None,
    user_tenant: str | None = None,
    target_tenant: str | None = None,
    user_department: str | None = None,
    target_department: str | None = None,
    enforce_department: bool = False,
) -> bool:
    return evaluate_access(
        roles,
        permission,
        role_matrix=role_matrix,
        user_tenant=user_tenant,
        target_tenant=target_tenant,
        user_department=user_department,
        target_department=target_department,
        enforce_department=enforce_department,
    ).allowed


class RBACPolicy:
    """Reusable multi-tenant RBAC policy evaluator."""

    def __init__(self, role_matrix: Mapping[str, Iterable[str]] | None = None) -> None:
        source = DEFAULT_ROLE_PERMISSIONS if role_matrix is None else role_matrix
        self.role_matrix: dict[str, frozenset[str]] = {k: frozenset(v) for k, v in source.items()}

    def check(
        self,
        claims: Mapping[str, Any],
        permission: str,
        *,
        target_tenant: str | None = None,
        target_department: str | None = None,
        enforce_department: bool = False,
    ) -> AccessDecision:
        roles = claims.get("roles") or ()
        if not isinstance(roles, (list, tuple, set, frozenset)):
            return AccessDecision(False, "invalid_roles_claim", permission)
        return evaluate_access(
            roles,
            permission,
            role_matrix=self.role_matrix,
            user_tenant=claims.get("tenant_id"),
            target_tenant=target_tenant,
            user_department=claims.get("department"),
            target_department=target_department,
            enforce_department=enforce_department,
        )

    def require(
        self,
        claims: Mapping[str, Any],
        permission: str,
        *,
        target_tenant: str | None = None,
        target_department: str | None = None,
        enforce_department: bool = False,
    ) -> AccessDecision:
        decision = self.check(
            claims,
            permission,
            target_tenant=target_tenant,
            target_department=target_department,
            enforce_department=enforce_department,
        )
        if not decision.allowed:
            raise AuthorizationError(f"Access denied ({decision.reason}) for '{permission}'")
        return decision


class ReplayWindowCache:
    """Thread-safe TTL-bounded nonce cache for webhook replay protection."""

    def __init__(self, *, max_entries: int = 50_000) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self.max_entries = int(max_entries)
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}

    def check_and_add(self, nonce: str, *, ttl_seconds: float, now: float | None = None) -> bool:
        """Return ``True`` if ``nonce`` is fresh and recorded; ``False`` if replayed."""
        ts = time.time() if now is None else float(now)
        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= ts]
            for k in expired:
                self._seen.pop(k, None)
            if nonce in self._seen:
                return False
            if len(self._seen) >= self.max_entries:
                oldest = min(self._seen.items(), key=lambda item: item[1])[0]
                self._seen.pop(oldest, None)
            self._seen[nonce] = ts + max(1.0, float(ttl_seconds))
            return True


def sign_hmac_webhook(raw_body: bytes, timestamp: str, nonce: str, secret: str) -> str:
    """Compute hex HMAC-SHA256 over ``{timestamp}.{nonce}.{raw_body}``."""
    material = f"{timestamp}.{nonce}.".encode("utf-8") + raw_body
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


def verify_hmac_webhook(
    raw_body: bytes,
    timestamp: str,
    nonce: str,
    secret: str,
    received_sig: str,
    *,
    max_skew_sec: int = 300,
    now: float | None = None,
    nonce_cache: ReplayWindowCache | None = None,
) -> tuple[bool, str]:
    """Verify HMAC-SHA256 webhook signature, replay window, and optional nonce uniqueness."""
    if not timestamp or not nonce or not received_sig:
        return False, "missing_signature_headers"
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False, "invalid_timestamp"
    ref_ts = int(time.time()) if now is None else int(now)
    if max_skew_sec > 0 and abs(ref_ts - ts_int) > max_skew_sec:
        return False, "timestamp_skew_exceeded"
    expected = sign_hmac_webhook(raw_body, timestamp, nonce, secret)
    if not hmac.compare_digest(expected, received_sig.strip().lower()):
        return False, "signature_mismatch"
    if nonce_cache is not None and not nonce_cache.check_and_add(
        nonce, ttl_seconds=max(60, max_skew_sec * 2), now=ref_ts
    ):
        return False, "nonce_replayed"
    return True, "ok"


def sign_feishu_bot_v2(timestamp: str, secret: str) -> str:
    """Compute Feishu custom-bot v2 base64 HMAC-SHA256 signature."""
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_feishu_bot_v2(
    timestamp: str,
    secret: str,
    received_sig: str,
    *,
    max_skew_sec: int = 300,
    now: float | None = None,
) -> tuple[bool, str]:
    """Verify Feishu custom-bot v2 signature with timestamp replay window."""
    if not timestamp or not received_sig:
        return False, "missing_signature_fields"
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False, "invalid_timestamp"
    ref_ts = int(time.time()) if now is None else int(now)
    if max_skew_sec > 0 and abs(ref_ts - ts_int) > max_skew_sec:
        return False, "timestamp_skew_exceeded"
    expected = sign_feishu_bot_v2(timestamp, secret)
    if not hmac.compare_digest(expected, received_sig.strip()):
        return False, "signature_mismatch"
    return True, "ok"


def sign_feishu_event_v2(timestamp: str, nonce: str, encrypt_key: str, raw_body: bytes) -> str:
    """Compute Feishu Event v2 signature ``SHA256(ts + nonce + encrypt_key + body)``."""
    return hashlib.sha256(f"{timestamp}{nonce}{encrypt_key}".encode("utf-8") + raw_body).hexdigest()


def verify_feishu_event_v2(
    timestamp: str,
    nonce: str,
    encrypt_key: str,
    raw_body: bytes,
    received_sig: str,
    *,
    max_skew_sec: int = 300,
    now: float | None = None,
    nonce_cache: ReplayWindowCache | None = None,
) -> tuple[bool, str]:
    """Verify Feishu Event v2 signature with timestamp replay window and optional nonce cache."""
    if not timestamp or not nonce or not received_sig:
        return False, "missing_signature_headers"
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False, "invalid_timestamp"
    ref_ts = int(time.time()) if now is None else int(now)
    if max_skew_sec > 0 and abs(ref_ts - ts_int) > max_skew_sec:
        return False, "timestamp_skew_exceeded"
    expected = sign_feishu_event_v2(timestamp, nonce, encrypt_key, raw_body)
    if not hmac.compare_digest(expected, received_sig.strip().lower()):
        return False, "signature_mismatch"
    if nonce_cache is not None and not nonce_cache.check_and_add(
        nonce, ttl_seconds=max(60, max_skew_sec * 2), now=ref_ts
    ):
        return False, "nonce_replayed"
    return True, "ok"


class AuthService:
    """SQLite-backed authentication, JWT issuance, refresh rotation, and RBAC service."""

    def __init__(
        self,
        db: SingularityDB,
        *,
        jwt_secret: str | None = None,
        issuer: str = DEFAULT_ISSUER,
        access_ttl_seconds: int = DEFAULT_ACCESS_TTL_SECONDS,
        refresh_ttl_seconds: int = DEFAULT_REFRESH_TTL_SECONDS,
        pbkdf2_iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        audit_log: AuditLog | None = None,
        rbac: RBACPolicy | None = None,
    ) -> None:
        self.db = db
        self.jwt_secret = jwt_secret if jwt_secret is not None else secrets.token_urlsafe(32)
        if len(self.jwt_secret) < 16:
            raise ValueError("jwt_secret must be at least 16 characters")
        self.issuer = issuer
        self.access_ttl_seconds = int(access_ttl_seconds)
        self.refresh_ttl_seconds = int(refresh_ttl_seconds)
        self.pbkdf2_iterations = int(pbkdf2_iterations)
        self.audit_log = audit_log if audit_log is not None else AuditLog(db)
        self.rbac = rbac if rbac is not None else RBACPolicy()

    @staticmethod
    def _safe_user(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        return {
            "user_id": row["user_id"],
            "username": row["username"],
            "tenant_id": row["tenant_id"],
            "department": row["department"],
            "roles": json.loads(row["roles_json"]),
            "is_active": bool(row["is_active"]),
        }

    def register_user(
        self,
        username: str,
        password: str,
        *,
        tenant_id: str = "default",
        department: str = "default",
        roles: Iterable[str] = ("viewer",),
        is_active: bool = True,
        now: float | None = None,
    ) -> dict[str, Any]:
        clean_user = username.strip()
        if not clean_user:
            raise ValueError("username must be non-empty")
        ts = time.time() if now is None else float(now)
        user_id = f"usr_{secrets.token_hex(8)}"
        pw_hash = hash_password(password, iterations=self.pbkdf2_iterations)
        role_list = sorted(set(str(r) for r in roles))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO users
                    (user_id, username, password_hash, tenant_id, department, roles_json, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    clean_user,
                    pw_hash,
                    tenant_id,
                    department,
                    json.dumps(role_list),
                    1 if is_active else 0,
                    ts,
                ),
            )
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._safe_user(row)

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM users WHERE user_id = ?", (user_id,))
        return self._safe_user(row) if row is not None else None

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM users WHERE username = ?", (username.strip(),))
        return self._safe_user(row) if row is not None else None

    def _issue_pair_locked(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        *,
        family_id: str,
        now: float,
    ) -> tuple[TokenPair, str]:
        iat = int(now)
        access_jti = f"acc_{secrets.token_hex(12)}"
        refresh_jti = f"ref_{secrets.token_hex(12)}"
        access_exp = iat + self.access_ttl_seconds
        refresh_exp = iat + self.refresh_ttl_seconds
        roles = json.loads(row["roles_json"])
        base = {
            "iss": self.issuer,
            "sub": row["user_id"],
            "username": row["username"],
            "tenant_id": row["tenant_id"],
            "department": row["department"],
            "roles": roles,
            "fam": family_id,
            "iat": iat,
            "nbf": iat,
        }
        access_token = encode_jwt(
            {**base, "typ": "access", "jti": access_jti, "exp": access_exp}, self.jwt_secret
        )
        refresh_token = encode_jwt(
            {**base, "typ": "refresh", "jti": refresh_jti, "exp": refresh_exp}, self.jwt_secret
        )
        conn.execute(
            """
            INSERT INTO refresh_tokens
                (jti, family_id, user_id, tenant_id, issued_at, expires_at, revoked)
            VALUES (?, ?, ?, ?, ?, ?, 0)
            """,
            (refresh_jti, family_id, row["user_id"], row["tenant_id"], iat, refresh_exp),
        )
        return (
            TokenPair(
                access_token=access_token,
                refresh_token=refresh_token,
                expires_in=self.access_ttl_seconds,
                refresh_expires_in=self.refresh_ttl_seconds,
                family_id=family_id,
                user=self._safe_user(row),
            ),
            refresh_jti,
        )

    def authenticate(self, username: str, password: str, *, now: float | None = None) -> TokenPair:
        ts = time.time() if now is None else float(now)
        clean_user = username.strip()
        row = self.db.query_one("SELECT * FROM users WHERE username = ?", (clean_user,))
        if row is None or not verify_password(password, row["password_hash"]):
            self.audit_log.record(
                "auth.login_failed",
                actor=clean_user,
                tenant_id=row["tenant_id"] if row is not None else None,
                resource_type="auth",
                outcome="denied",
                detail={"reason": "bad_credentials"},
                now=ts,
            )
            raise AuthenticationError("Invalid username or password")
        if not row["is_active"]:
            self.audit_log.record(
                "auth.login_failed",
                actor=clean_user,
                tenant_id=row["tenant_id"],
                resource_type="auth",
                outcome="denied",
                detail={"reason": "inactive_user"},
                now=ts,
            )
            raise AuthenticationError("User account is disabled")

        family_id = f"fam_{secrets.token_hex(8)}"
        with self.db.transaction() as conn:
            pair, _ = self._issue_pair_locked(conn, row, family_id=family_id, now=ts)  # type: ignore[arg-type]
            self.audit_log.record(
                "auth.login_succeeded",
                actor=clean_user,
                tenant_id=row["tenant_id"],
                resource_type="session",
                resource_id=family_id,
                detail={"roles": json.loads(row["roles_json"])},
                now=ts,
                conn=conn,
            )
        return pair

    def is_jti_revoked(self, jti: str) -> bool:
        return self.db.query_one("SELECT 1 AS hit FROM revoked_jtis WHERE jti = ?", (jti,)) is not None

    def _revoke_jti_locked(
        self,
        conn: sqlite3.Connection,
        jti: str,
        token_type: str,
        user_id: str,
        expires_at: float,
        reason: str,
        now: float,
    ) -> None:
        conn.execute(
            """
            INSERT OR IGNORE INTO revoked_jtis
                (jti, token_type, user_id, expires_at, revoked_at, reason)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (jti, token_type, user_id, expires_at, now, reason),
        )

    def _revoke_family_locked(
        self,
        conn: sqlite3.Connection,
        family_id: str,
        reason: str,
        now: float,
    ) -> int:
        rows = conn.execute(
            "SELECT jti, user_id, expires_at FROM refresh_tokens WHERE family_id = ? AND revoked = 0",
            (family_id,),
        ).fetchall()
        conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (family_id,))
        for r in rows:
            self._revoke_jti_locked(
                conn, r["jti"], "refresh", r["user_id"], float(r["expires_at"]), reason, now
            )
        return len(rows)

    def verify_access_token(self, token: str, *, now: float | None = None) -> dict[str, Any]:
        return decode_jwt(
            token,
            self.jwt_secret,
            now=now,
            expected_type="access",
            issuer=self.issuer,
            revoked_checker=self.is_jti_revoked,
        )

    def rotate_refresh_token(self, refresh_token: str, *, now: float | None = None) -> TokenPair:
        """Rotate a valid refresh token. Replaying a rotated/revoked token revokes its entire family."""
        ts = time.time() if now is None else float(now)
        claims = decode_jwt(
            refresh_token,
            self.jwt_secret,
            now=ts,
            expected_type="refresh",
            issuer=self.issuer,
        )
        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti:
            raise InvalidTokenError("Refresh token missing jti")

        replay_detected = False
        revoked_count = 0
        family_id = str(claims.get("fam") or "")
        user_id = str(claims.get("sub") or "")
        tenant_id = str(claims.get("tenant_id") or "")
        pair: TokenPair | None = None

        with self.db.transaction() as conn:
            token_row = conn.execute("SELECT * FROM refresh_tokens WHERE jti = ?", (jti,)).fetchone()
            if token_row is None:
                raise InvalidTokenError("Unknown refresh token")
            family_id = str(token_row["family_id"])
            user_id = str(token_row["user_id"])
            tenant_id = str(token_row["tenant_id"])

            if token_row["rotated_at"] is not None or int(token_row["revoked"]) == 1:
                revoked_count = self._revoke_family_locked(conn, family_id, "refresh_replay", ts)
                replay_detected = True
            else:
                user_row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
                if user_row is None or not user_row["is_active"]:
                    self._revoke_family_locked(conn, family_id, "user_inactive", ts)
                    replay_detected = True
                    revoked_count = -1
                else:
                    pair, new_jti = self._issue_pair_locked(conn, user_row, family_id=family_id, now=ts)
                    conn.execute(
                        "UPDATE refresh_tokens SET rotated_at = ?, replaced_by_jti = ?, revoked = 1 WHERE jti = ?",
                        (ts, new_jti, jti),
                    )
                    self._revoke_jti_locked(
                        conn, jti, "refresh", user_id, float(token_row["expires_at"]), "rotated", ts
                    )

        if replay_detected:
            event_name = "auth.refresh_replay_revoked_family" if revoked_count >= 0 else "auth.refresh_inactive_revoked"
            self.audit_log.record(
                event_name,
                actor=user_id,
                tenant_id=tenant_id,
                resource_type="session",
                resource_id=family_id,
                outcome="security_alert",
                detail={"replayed_jti": jti, "revoked_tokens": max(0, revoked_count)},
                now=ts,
            )
            raise TokenRevokedError("Refresh token replay detected; entire session family revoked")

        assert pair is not None
        return pair

    def revoke_access_token(self, token: str, *, reason: str = "logout", now: float | None = None) -> bool:
        """Revoke an access token's ``jti`` (and optionally its session family via ``revoke_family``)."""
        ts = time.time() if now is None else float(now)
        claims = decode_jwt(token, self.jwt_secret, now=ts, expected_type="access", issuer=self.issuer)
        with self.db.transaction() as conn:
            self._revoke_jti_locked(
                conn,
                str(claims["jti"]),
                "access",
                str(claims.get("sub") or ""),
                float(claims["exp"]),
                reason,
                ts,
            )
        return True

    def revoke_family(self, family_id: str, *, reason: str = "logout", now: float | None = None) -> int:
        ts = time.time() if now is None else float(now)
        with self.db.transaction() as conn:
            count = self._revoke_family_locked(conn, family_id, reason, ts)
        self.audit_log.record(
            "auth.session_family_revoked",
            resource_type="session",
            resource_id=family_id,
            detail={"reason": reason, "revoked_tokens": count},
            now=ts,
        )
        return count

    def active_family_tokens(self, family_id: str) -> int:
        row = self.db.query_one(
            "SELECT COUNT(*) AS cnt FROM refresh_tokens WHERE family_id = ? AND revoked = 0 AND rotated_at IS NULL",
            (family_id,),
        )
        return int(row["cnt"]) if row else 0
