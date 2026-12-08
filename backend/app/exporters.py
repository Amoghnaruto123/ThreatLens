import csv
import io
import ipaddress
import uuid
from datetime import datetime, timezone

from app.models import TLP, IndicatorType
from app.scoring import severity_label

# Namespace recommended by the STIX 2.1 spec for deterministic identifiers.
STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
IDENTITY_ID = f"identity--{uuid.uuid5(STIX_NAMESPACE, 'ThreatLens')}"
IDENTITY_CREATED = "2026-12-01T00:00:00.000Z"

# Standard TLP 1.0 marking definitions predefined by STIX 2.1 (TLP:CLEAR maps to TLP:WHITE).
TLP_MARKINGS = {
    TLP.clear: "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    TLP.green: "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    TLP.amber: "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    TLP.red: "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}

HASH_NAMES = {
    IndicatorType.hash_md5: "MD5",
    IndicatorType.hash_sha1: "SHA-1",
    IndicatorType.hash_sha256: "SHA-256",
}

CSV_COLUMNS = [
    "value", "type", "severity_score", "severity_label", "confidence", "tlp", "status",
    "sources", "first_seen", "last_seen",
]


def stix_time(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def stix_pattern(kind: IndicatorType, value: str) -> str | None:
    if kind == IndicatorType.ip:
        version = ipaddress.ip_address(value).version
        return f"[ipv{version}-addr:value = {_quote(value)}]"
    if kind == IndicatorType.domain:
        return f"[domain-name:value = {_quote(value)}]"
    if kind == IndicatorType.url:
        return f"[url:value = {_quote(value)}]"
    if kind == IndicatorType.email:
        return f"[email-addr:value = {_quote(value)}]"
    if kind in HASH_NAMES:
        return f"[file:hashes.'{HASH_NAMES[kind]}' = {_quote(value)}]"
    return None


def _object_id(stix_type: str, kind: IndicatorType, value: str) -> str:
    return f"{stix_type}--{uuid.uuid5(STIX_NAMESPACE, f'{kind.value}:{value}')}"


def identity() -> dict:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": IDENTITY_ID,
        "created": IDENTITY_CREATED,
        "modified": IDENTITY_CREATED,
        "name": "ThreatLens",
        "identity_class": "system",
    }


def to_stix_object(ind, feeds) -> dict:
    common = {
        "spec_version": "2.1",
        "created": stix_time(ind.created_at),
        "modified": stix_time(max(ind.updated_at, ind.created_at)),
        "created_by_ref": IDENTITY_ID,
        "confidence": max(0, min(100, int(ind.confidence))),
        "object_marking_refs": [TLP_MARKINGS[ind.tlp]],
        "x_threatlens_severity": ind.severity_score,
        "x_threatlens_sources": sorted(feeds or []),
    }
    if ind.type == IndicatorType.cve:
        return {
            "type": "vulnerability",
            "id": _object_id("vulnerability", ind.type, ind.value),
            "name": ind.value,
            "external_references": [{"source_name": "cve", "external_id": ind.value}],
            **common,
        }
    return {
        "type": "indicator",
        "id": _object_id("indicator", ind.type, ind.value),
        "name": f"{severity_label(ind.severity_score)} {ind.type.value}: {ind.value}"[:250],
        "indicator_types": ["malicious-activity"],
        "pattern": stix_pattern(ind.type, ind.value),
        "pattern_type": "stix",
        "valid_from": stix_time(ind.first_seen),
        **common,
    }


def to_stix_bundle(rows) -> dict:
    objects = [identity()] + [to_stix_object(ind, feeds) for ind, feeds in rows]
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def safe_cell(value) -> str:
    if isinstance(value, (list, tuple)):
        text = "; ".join(str(v) for v in value)
    elif isinstance(value, datetime):
        text = value.astimezone(timezone.utc).isoformat()
    elif value is None:
        text = ""
    else:
        text = str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def to_csv(rows) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for ind, feeds in rows:
        writer.writerow(
            [
                safe_cell(v)
                for v in (
                    ind.value, ind.type.value, ind.severity_score, severity_label(ind.severity_score),
                    ind.confidence, ind.tlp.value, ind.status.value, sorted(feeds or []),
                    ind.first_seen, ind.last_seen,
                )
            ]
        )
    return buffer.getvalue()
