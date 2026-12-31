"""Strict read-only HTTP JSON device profiles (schema 2).

No URLs in profiles, no hostnames, no templates, no expressions and no writes.
Only approved go-e keys at a fixed endpoint in this initial version.
"""
from dataclasses import dataclass
import json
import math
import re
from pathlib import Path

KEY = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")

# V2 deliberately starts with a small, audited protocol surface.
# Do not extend to arbitrary HTTP paths, templates or writes.
GOE_FIELDS = {
    "wallbox_charging_power_w": ("nrg", 11, "W", 10),
    "wallbox_total_energy_wh": ("eto", None, "Wh", 1),
    "wallbox_set_current_a": ("amp", None, "A", 1),
    "wallbox_vehicle_status_code": ("car", None, "", 1),
    "wallbox_charge_allowed": ("alw", None, "", 1),
}
BOUNDS = {
    "wallbox_charging_power_w": (0, 100000),
    "wallbox_total_energy_wh": (0, 1e12),
    "wallbox_set_current_a": (0, 80),
    "wallbox_vehicle_status_code": (0, 5),
    "wallbox_charge_allowed": (0, 1),
}


@dataclass(frozen=True)
class HttpField:
    metric: str
    key: str
    index: int | None
    unit: str
    factor: float
    minimum: float
    maximum: float


@dataclass(frozen=True)
class HttpProfile:
    id: str
    name: str
    version: str
    manufacturer: str
    family: str
    category: str
    description: str
    compatibility: str
    source: str
    endpoint: str
    fields: tuple[HttpField, ...]


def load_http_profile(data: dict) -> HttpProfile:
    required = {"schema_version", "id", "version", "name", "manufacturer",
                "family", "category", "protocol", "read_only", "compatibility",
                "description", "source", "endpoint", "fields"}
    if not isinstance(data, dict) or set(data) != required:
        raise ValueError("Unexpected HTTP profile keys")
    if (type(data["schema_version"]) is not int or data["schema_version"] != 2
            or data["protocol"] != "http_json" or data["read_only"] is not True
            or data["category"] != "wallbox"
            or data["endpoint"] != "/api/status"
            or not isinstance(data["id"], str) or not KEY.fullmatch(data["id"])
            or not isinstance(data["version"], str) or not VERSION.fullmatch(data["version"])):
        raise ValueError("Unsupported HTTP profile capabilities")
    for key in ("name", "manufacturer", "family", "description", "compatibility", "source"):
        if not isinstance(data[key], str) or not 1 <= len(data[key]) <= 500:
            raise ValueError("Invalid HTTP profile metadata")
    if data["manufacturer"] != "go-e":
        raise ValueError("Only audited go-e HTTP v2 semantics supported")
    fields = data["fields"]
    if not isinstance(fields, list) or not 1 <= len(fields) <= len(GOE_FIELDS):
        raise ValueError("Invalid HTTP field list")
    parsed, seen = [], set()
    required_fields = {"metric", "key", "index", "unit", "factor", "minimum", "maximum"}
    for field in fields:
        if not isinstance(field, dict) or set(field) != required_fields:
            raise ValueError("Unexpected HTTP field definition")
        metric = field["metric"]
        if metric not in GOE_FIELDS or metric in seen:
            raise ValueError("Unknown or duplicate HTTP field")
        key, index, unit, factor = GOE_FIELDS[metric]
        if (field["key"] != key or type(field["index"]) not in (int, type(None))
                or field["index"] != index or field["unit"] != unit
                or type(field["factor"]) not in (int, float)
                or field["factor"] != factor):
            raise ValueError("Unapproved HTTP field source or scaling")
        low, high = BOUNDS[metric]
        if (type(field["minimum"]) not in (int, float)
                or type(field["maximum"]) not in (int, float)
                or not math.isfinite(field["minimum"])
                or not math.isfinite(field["maximum"])
                or field["minimum"] < low or field["maximum"] > high
                or field["minimum"] > field["maximum"]):
            raise ValueError("Unsafe HTTP measurement bounds")
        seen.add(metric)
        parsed.append(HttpField(**field))
    if "wallbox_vehicle_status_code" not in seen:
        raise ValueError("Wallbox profile requires vehicle status verification")
    return HttpProfile(
        id=data["id"], name=data["name"], version=data["version"],
        manufacturer=data["manufacturer"], family=data["family"],
        category=data["category"], description=data["description"],
        compatibility=data["compatibility"], source=data["source"],
        endpoint=data["endpoint"], fields=tuple(parsed))
