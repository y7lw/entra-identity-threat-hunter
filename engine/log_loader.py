"""Parse and validate Entra ID sign-in and audit logs into typed dataclasses.

The input is one JSON object, ``{"signInLogs": [...], "auditLogs": [...]}``,
whose records follow a simplified subset of the Microsoft Graph ``signIn`` and
``directoryAudit`` shapes. The original record is kept on every event so that
alerts can show untouched evidence.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class LogValidationError(ValueError):
    """Raised when a log file or record does not match the expected schema."""


@dataclass(frozen=True)
class SignInEvent:
    id: str
    timestamp: datetime
    user_principal_name: str
    ip_address: str
    app: str
    error_code: int
    country: str
    city: str
    latitude: float | None
    longitude: float | None
    auth_protocol: str
    risk_level: str
    device_managed: bool
    failure_reason: str
    raw: dict[str, Any] = field(repr=False, compare=False)

    @property
    def success(self) -> bool:
        return self.error_code == 0


@dataclass(frozen=True)
class AuditEvent:
    id: str
    timestamp: datetime
    activity: str
    result: str
    initiator: str          # user principal name, or app display name
    initiator_ip: str
    target_resources: tuple[dict[str, Any], ...]
    raw: dict[str, Any] = field(repr=False, compare=False)

    @property
    def success(self) -> bool:
        return self.result.lower() == "success"

    def modified_property(self, name: str, which: str = "newValue") -> str:
        """Return a modified property's value from any target, or ''."""
        for target in self.target_resources:
            for prop in target.get("modifiedProperties") or []:
                if prop.get("displayName") == name:
                    return str(prop.get(which) or "")
        return ""


@dataclass(frozen=True)
class LogBundle:
    sign_ins: tuple[SignInEvent, ...]
    audits: tuple[AuditEvent, ...]


def parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp has no timezone")
    return parsed.astimezone(timezone.utc)


def _require(record: dict, key: str, kind: type) -> Any:
    value = record.get(key)
    if not isinstance(value, kind) or value == "":
        raise ValueError(f"'{key}' must be a non-empty {kind.__name__}")
    return value


def _optional_dict(record: dict, key: str) -> dict:
    value = record.get(key) or {}
    if not isinstance(value, dict):
        raise ValueError(f"'{key}' must be an object")
    return value


def _parse_sign_in(r: dict) -> SignInEvent:
    status = _require(r, "status", dict)
    error_code = status.get("errorCode")
    if not isinstance(error_code, int):
        raise ValueError("'status.errorCode' must be an integer")
    location = _optional_dict(r, "location")
    geo = _optional_dict(location, "geoCoordinates")
    lat, lon = geo.get("latitude"), geo.get("longitude")
    for coordinate in (lat, lon):
        if coordinate is not None and not isinstance(coordinate, (int, float)):
            raise ValueError("geoCoordinates must be numeric")
    return SignInEvent(
        id=_require(r, "id", str),
        timestamp=parse_timestamp(_require(r, "createdDateTime", str)),
        user_principal_name=_require(r, "userPrincipalName", str).lower(),
        ip_address=_require(r, "ipAddress", str),
        app=str(r.get("appDisplayName") or ""),
        error_code=error_code,
        country=str(location.get("countryOrRegion") or ""),
        city=str(location.get("city") or ""),
        latitude=lat,
        longitude=lon,
        auth_protocol=str(r.get("authenticationProtocol") or "none"),
        risk_level=str(r.get("riskLevelDuringSignIn") or "none").lower(),
        device_managed=bool(_optional_dict(r, "deviceDetail").get("isManaged")),
        failure_reason=str(status.get("failureReason") or ""),
        raw=r,
    )


def _parse_audit(r: dict) -> AuditEvent:
    initiated_by = _require(r, "initiatedBy", dict)
    user = _optional_dict(initiated_by, "user")
    app = _optional_dict(initiated_by, "app")
    initiator = str(user.get("userPrincipalName") or "").lower() or str(app.get("displayName") or "")
    if not initiator:
        raise ValueError("'initiatedBy' needs a user.userPrincipalName or app.displayName")
    targets = r.get("targetResources") or []
    if not isinstance(targets, list) or not all(isinstance(t, dict) for t in targets):
        raise ValueError("'targetResources' must be a list of objects")
    return AuditEvent(
        id=_require(r, "id", str),
        timestamp=parse_timestamp(_require(r, "activityDateTime", str)),
        activity=_require(r, "activityDisplayName", str),
        result=_require(r, "result", str),
        initiator=initiator,
        initiator_ip=str(user.get("ipAddress") or ""),
        target_resources=tuple(targets),
        raw=r,
    )


def parse_logs(data: Any) -> LogBundle:
    """Validate a decoded JSON document and return events sorted by time."""
    if not isinstance(data, dict) or not {"signInLogs", "auditLogs"} <= data.keys():
        raise LogValidationError("Expected an object with 'signInLogs' and 'auditLogs' arrays")
    parsed: dict[str, list] = {}
    seen: set[str] = set()
    for section, parser in (("signInLogs", _parse_sign_in), ("auditLogs", _parse_audit)):
        records = data[section]
        if not isinstance(records, list):
            raise LogValidationError(f"'{section}' must be an array")
        parsed[section] = []
        for index, record in enumerate(records):
            try:
                if not isinstance(record, dict):
                    raise ValueError("record must be an object")
                event = parser(record)
                if event.id in seen:
                    raise ValueError(f"duplicate id '{event.id}'")
            except (ValueError, TypeError, AttributeError) as exc:
                raise LogValidationError(f"{section}[{index}]: {exc}") from exc
            seen.add(event.id)
            parsed[section].append(event)
        parsed[section].sort(key=lambda e: (e.timestamp, e.id))
    return LogBundle(tuple(parsed["signInLogs"]), tuple(parsed["auditLogs"]))


def load_logs(path: str | Path) -> LogBundle:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LogValidationError(f"Invalid JSON: {exc}") from exc
    return parse_logs(data)
