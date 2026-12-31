"""Schema 3: restricted, read-only Shelly TopAC RPC profile metadata.

A profile is data only; it cannot choose RPC method names or write operations.
"""
import math
import re
from dataclasses import dataclass

PROFILE_ID = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")

# metric -> (service role, path in GetStatus response, unit, scale, min, max)
ALLOWED = {
    "wallbox_charging_power_w": ("phase_info", "value.total_power", "W", 1000, 0, 30000),
    "wallbox_total_energy_wh": ("phase_info", "value.total_act_energy", "Wh", 1000, 0, 1e12),
    "wallbox_session_energy_wh": ("energy_charge", "value", "Wh", 1000, 0, 1e9),
    "wallbox_set_current_a": ("current_limit", "value", "A", 1, 0, 32),
    "wallbox_charge_current_a": ("phase_info", "value.total_current", "A", 1, 0, 100),
    "wallbox_phase_a_voltage_v": ("phase_info", "value.phase_a.voltage", "V", 1, 0, 300),
    "wallbox_phase_b_voltage_v": ("phase_info", "value.phase_b.voltage", "V", 1, 0, 300),
    "wallbox_phase_c_voltage_v": ("phase_info", "value.phase_c.voltage", "V", 1, 0, 300),
    "wallbox_phase_a_current_a": ("phase_info", "value.phase_a.current", "A", 1, 0, 32),
    "wallbox_phase_b_current_a": ("phase_info", "value.phase_b.current", "A", 1, 0, 32),
    "wallbox_phase_c_current_a": ("phase_info", "value.phase_c.current", "A", 1, 0, 32),
    "wallbox_phase_a_power_w": ("phase_info", "value.phase_a.power", "W", 1000, 0, 12000),
    "wallbox_phase_b_power_w": ("phase_info", "value.phase_b.power", "W", 1000, 0, 12000),
    "wallbox_phase_c_power_w": ("phase_info", "value.phase_c.power", "W", 1000, 0, 12000),
}

@dataclass(frozen=True)
class ShellyField:
    metric: str
    role: str
    path: str
    unit: str
    factor: float
    minimum: float
    maximum: float

@dataclass(frozen=True)
class ShellyProfile:
    id: str
    version: str
    name: str
    manufacturer: str
    family: str
    category: str
    description: str
    compatibility: str
    source: str
    fields: tuple[ShellyField, ...]


def load_shelly_profile(data: dict) -> ShellyProfile:
    required = {"schema_version", "id", "version", "name", "manufacturer",
                "family", "category", "protocol", "read_only", "compatibility",
                "description", "source", "fields"}
    if not isinstance(data, dict) or set(data) != required:
        raise ValueError("Unexpected Shelly profile keys")
    if (type(data["schema_version"]) is not int or data["schema_version"] != 3
            or data["protocol"] != "shelly_rpc"
            or data["read_only"] is not True or data["category"] != "wallbox"
            or data["manufacturer"] != "Shelly/TopAC"
            or not isinstance(data["id"], str) or not PROFILE_ID.fullmatch(data["id"])
            or not isinstance(data["version"], str) or not VERSION.fullmatch(data["version"])):
        raise ValueError("Unsupported Shelly RPC capabilities")
    for key in ("name", "manufacturer", "family", "description", "compatibility", "source"):
        if not isinstance(data[key], str) or not 1 <= len(data[key]) <= 500:
            raise ValueError("Invalid Shelly metadata")
    raw_fields = data["fields"]
    if not isinstance(raw_fields, list) or not 1 <= len(raw_fields) <= len(ALLOWED):
        raise ValueError("Invalid Shelly fields")
    fields, seen = [], set()
    for field in raw_fields:
        if not isinstance(field, dict) or set(field) != {
                "metric", "role", "path", "unit", "factor", "minimum", "maximum"}:
            raise ValueError("Unexpected Shelly field definition")
        metric = field["metric"]
        if metric not in ALLOWED or metric in seen:
            raise ValueError("Unknown or duplicate Shelly metric")
        role, path, unit, factor, minimum, maximum = ALLOWED[metric]
        if ((field["role"], field["path"], field["unit"], field["factor"])
                != (role, path, unit, factor)
                or type(field["minimum"]) not in (int, float)
                or type(field["maximum"]) not in (int, float)
                or not math.isfinite(field["minimum"]) or not math.isfinite(field["maximum"])
                or not minimum <= field["minimum"] <= field["maximum"] <= maximum):
            raise ValueError("Unsafe Shelly field source or scaling")
        fields.append(ShellyField(**field))
        seen.add(metric)
    if "wallbox_charging_power_w" not in seen:
        raise ValueError("Shelly profile requires charging power")
    return ShellyProfile(
        id=data["id"], version=data["version"], name=data["name"],
        manufacturer=data["manufacturer"], family=data["family"],
        category=data["category"], description=data["description"],
        compatibility=data["compatibility"], source=data["source"],
        fields=tuple(fields))
