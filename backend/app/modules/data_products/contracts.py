"""سجل عقود إخراج المشروع 1 — قراءة وفحص وإصدارات.

كل عقد ملف JSON Schema داخل ``schemas/`` ويُدار عبر ``schemas/contracts.json``.
الفحص لا يغيّر أي بيانات؛ هو بوابة تحقق يمكن تشغيلها يدوياً أو من CI.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema
from jsonschema import Draft202012Validator, FormatChecker

from app.core.config import get_settings
from app.core.exceptions import NotFoundError, ValidationFailedError

_REGISTRY_NAME = "contracts.json"
_MAX_ERRORS = 50


def _schema_dir() -> Path:
    return get_settings().repo_root / "schemas"


def _read_registry() -> dict[str, Any]:
    path = _schema_dir() / _REGISTRY_NAME
    if not path.is_file():
        raise RuntimeError(f"contract registry is missing: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"contract registry is invalid JSON: {path}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("contracts"), list):
        raise RuntimeError("contract registry must contain a contracts array")
    return data


def _load_schema(entry: dict[str, Any]) -> tuple[dict[str, Any], str]:
    schema_name = str(entry.get("schema") or "")
    path = _schema_dir() / schema_name
    if not path.is_file():
        raise RuntimeError(f"contract schema is missing: {path}")
    raw = path.read_bytes()
    try:
        schema = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"contract schema is invalid JSON: {path}") from exc
    try:
        Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise RuntimeError(f"contract schema is invalid: {path}") from exc
    return schema, hashlib.sha256(raw).hexdigest()


def list_contracts_service() -> dict[str, Any]:
    registry = _read_registry()
    contracts: list[dict[str, Any]] = []
    for entry in registry["contracts"]:
        if not isinstance(entry, dict) or not entry.get("name") or not entry.get("version"):
            raise RuntimeError("each contract requires name and version")
        schema, digest = _load_schema(entry)
        contracts.append(
            {
                "name": entry["name"],
                "version": str(entry["version"]),
                "schema": entry.get("schema"),
                "status": entry.get("status", "active"),
                "owner": entry.get("owner", "project_1"),
                "consumers": list(entry.get("consumers") or []),
                "compatibility": entry.get("compatibility", "backward"),
                "description": entry.get("description"),
                "schema_id": schema.get("$id"),
                "schema_title": schema.get("title"),
                "schema_sha256": digest,
            }
        )
    return {
        "registry_version": registry.get("registry_version", "1.0"),
        "contract_count": len(contracts),
        "contracts": contracts,
        "generated_at": datetime.now(UTC).isoformat(),
    }


def _resolve_contract(name: str, version: str | None) -> dict[str, Any]:
    registry = _read_registry()
    matches = [
        entry
        for entry in registry["contracts"]
        if entry.get("name") == name and (version is None or str(entry.get("version")) == version)
    ]
    if not matches:
        raise NotFoundError(f"العقد غير موجود: {name}{f' v{version}' if version else ''}")
    if version is None:
        active = [entry for entry in matches if entry.get("status", "active") == "active"]
        matches = active or matches
    entry = matches[-1]
    entry = dict(entry)
    entry.setdefault("name", name)
    entry.setdefault("version", version or "1.0")
    return entry


def validate_payload_service(
    name: str,
    version: str | None,
    payload: dict[str, Any],
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValidationFailedError("الحمولة يجب أن تكون كائناً JSON")
    entry = _resolve_contract(name, version)
    schema, digest = _load_schema(entry)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(payload), key=lambda error: list(error.path) or [""])
    formatted = [
        {
            "path": "/".join(str(part) for part in error.absolute_path) or "/",
            "message": error.message,
            "validator": error.validator,
        }
        for error in errors[:_MAX_ERRORS]
    ]
    return {
        "valid": not errors,
        "contract": entry["name"],
        "version": str(entry["version"]),
        "schema_sha256": digest,
        "error_count": len(errors),
        "errors": formatted,
        "truncated": len(errors) > _MAX_ERRORS,
        "checked_at": datetime.now(UTC).isoformat(),
    }
