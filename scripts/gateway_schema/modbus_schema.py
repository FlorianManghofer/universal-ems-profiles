"""Modbus profile schemas 1 and 4: strict validation and register decoding.

Standard library only, on purpose: the profile repository vendors this file, so
the release signer and the gateway apply exactly the same rules. A profile is
data. It cannot contain code, network addresses or write operations.
"""
import math
import re
import struct
from dataclasses import dataclass

KEY = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+$")
CATEGORIES = ("inverter", "meter", "battery", "heat_pump", "wallbox", "ventilation", "other")
METADATA = ("name", "manufacturer", "family", "description", "compatibility", "source")

# Schema 1 stays frozen: gateways in the field already implement it.
V1_KINDS = {"float32_swapped": 2, "uint16": 1}
V1_UNITS = {"", "W", "°C", "%", "V", "A", "Hz"}

V4_TYPES = {"uint16": 1, "int16": 1, "uint32": 2, "int32": 2,
            "uint64": 4, "int64": 4, "float32": 2, "float64": 4}
_FORMATS = {"uint16": ">H", "int16": ">h", "uint32": ">I", "int32": ">i",
            "uint64": ">Q", "int64": ">q", "float32": ">f", "float64": ">d"}

# unit -> default Home Assistant device class
UNITS = {
    "": None, "%": None, "W": "power", "kW": "power", "Wh": "energy", "kWh": "energy",
    "MWh": "energy", "var": "reactive_power", "VA": "apparent_power",
    "V": "voltage", "A": "current", "Hz": "frequency", "°C": "temperature",
    "bar": "pressure", "mbar": "pressure", "Pa": "pressure",
    "L/h": "volume_flow_rate", "L/min": "volume_flow_rate", "m³/h": "volume_flow_rate",
    "m³": None, "L": None, "s": "duration", "min": "duration", "h": "duration",
    "ppm": None, "rpm": None,
}
# Classes a profile may choose when the unit alone is ambiguous.
CLASS_UNITS = {"battery": {"%"}, "humidity": {"%"}, "carbon_dioxide": {"ppm"},
               "water": {"L", "m³"}}
STATE_CLASSES = ("measurement", "total", "total_increasing")


@dataclass(frozen=True)
class Register:
    metric: str
    address: int
    words: int
    kind: str
    unit: str
    factor: float = 1.0
    minimum: float | None = None
    maximum: float | None = None
    # Schema 4 only:
    label: str = ""
    table: str = "input"
    word_order: str = "big"
    offset: float = 0.0
    scale_address: int | None = None
    invalid: tuple[int, ...] = ()
    bit_offset: int | None = None
    bit_length: int | None = None
    values: tuple[tuple[int, str], ...] = ()
    device_class: str | None = None
    state_class: str | None = None


@dataclass(frozen=True)
class Sum:
    """Calculated value: sum of measurements times factor (schema 4)."""
    metric: str
    label: str
    unit: str
    terms: tuple[tuple[str, float, bool], ...]  # metric, factor, optional
    device_class: str | None = None
    state_class: str | None = None
    values: tuple[tuple[int, str], ...] = ()

    def calculate(self, values: dict[str, float], unavailable: set[str]) -> float | None:
        """None if a term is missing. An optional term counts as 0, but only if
        the device itself reports it as not available (e.g. unused PV input)."""
        total = 0.0
        for metric, factor, optional in self.terms:
            if metric in values:
                total += values[metric] * factor
            elif not (optional and metric in unavailable):
                return None
        return None if all(metric not in values for metric, _, _ in self.terms) else total


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    manufacturer: str
    family: str
    description: str
    registers: tuple[Register, ...]
    version: str = "1.0.0"
    category: str = "heat_pump"
    compatibility: str = ""
    source: str = ""
    schema_version: int = 1
    default_port: int = 502
    default_unit_id: int = 1
    max_read: int = 125
    sums: tuple[Sum, ...] = ()

    @property
    def measurements(self) -> tuple:
        return (*self.registers, *self.sums)


def _number(value) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


def _metadata(data: dict) -> None:
    if not isinstance(data["id"], str) or not KEY.fullmatch(data["id"]):
        raise ValueError("Invalid profile identifier")
    if not isinstance(data["version"], str) or not VERSION.fullmatch(data["version"]):
        raise ValueError("Invalid semantic profile version")
    for key in METADATA:
        if not isinstance(data[key], str) or not 1 <= len(data[key]) <= 500:
            raise ValueError(f"Invalid profile metadata: {key}")


def parse_v1(data: dict) -> Profile:
    required = {"schema_version", "id", "version", "category", "protocol",
                "read_only", "registers", *METADATA}
    if not isinstance(data, dict) or set(data) != required:
        raise ValueError("Unexpected profile keys")
    if data["schema_version"] != 1 or data["protocol"] != "modbus_tcp" or data["read_only"] is not True:
        raise ValueError("Only read-only Modbus TCP profile schema 1 is supported")
    _metadata(data)
    if data["category"] != "heat_pump":
        raise ValueError("Unsupported device category")
    raw_registers = data["registers"]
    if not isinstance(raw_registers, list) or not 1 <= len(raw_registers) <= 64:
        raise ValueError("Invalid number of profile registers")
    seen, occupied, registers = set(), set(), []
    fields = {"metric", "address", "words", "kind", "unit", "factor", "minimum", "maximum"}
    for item in raw_registers:
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError("Unexpected register fields")
        metric, kind = item["metric"], item["kind"]
        address, words = item["address"], item["words"]
        if (not isinstance(metric, str) or not KEY.fullmatch(metric)
                or metric in seen or not isinstance(kind, str) or kind not in V1_KINDS
                or type(address) is not int or not 0 <= address <= 65534
                or type(words) is not int or words != V1_KINDS[kind]
                or address + words > 65536
                or not isinstance(item["unit"], str) or item["unit"] not in V1_UNITS):
            raise ValueError("Invalid register definition")
        locations = set(range(address, address + words))
        if occupied & locations:
            raise ValueError("Overlapping register addresses")
        occupied |= locations
        seen.add(metric)
        if (not all(_number(item[k]) for k in ("factor", "minimum", "maximum"))
                or not 0 < item["factor"] <= 1_000_000 or item["minimum"] > item["maximum"]):
            raise ValueError("Invalid register scaling or bounds")
        registers.append(Register(**item))
    return Profile(registers=tuple(registers), **{k: data[k] for k in ("id", "version", "category", *METADATA)})


def _classes(where: str, item: dict, unit: str, has_values: bool) -> tuple[str | None, str | None]:
    device_class = item.get("device_class", UNITS[unit])
    if has_values:
        if unit or "device_class" in item or "state_class" in item:
            raise ValueError(f"{where}: 'values' excludes unit, device_class and state_class")
        return "enum", None
    if device_class is not None and device_class != UNITS[unit] and unit not in CLASS_UNITS.get(str(device_class), ()):
        raise ValueError(f"{where}: device_class does not match unit")
    # Home Assistant only accepts totals for energy and water meters.
    default = ("total_increasing" if device_class in ("energy", "water")
               else "measurement" if unit else None)
    state_class = item.get("state_class", default)
    if state_class is not None and state_class not in STATE_CLASSES:
        raise ValueError(f"{where}: unknown state_class")
    if device_class in ("energy", "water") and state_class == "measurement":
        raise ValueError(f"{where}: energy and water need state_class total or total_increasing")
    return device_class, state_class


def _register_v4(item: dict) -> Register:
    required = {"metric", "label", "table", "address", "type", "unit", "minimum", "maximum"}
    optional = {"word_order", "factor", "offset", "scale_address", "invalid",
                "bits", "values", "device_class", "state_class"}
    if not isinstance(item, dict):
        raise ValueError("Register must be an object")
    where = str(item.get("metric"))[:64]
    if required - set(item):
        raise ValueError(f"{where}: missing {', '.join(sorted(required - set(item)))}")
    if set(item) - required - optional:
        raise ValueError(f"{where}: unknown {', '.join(sorted(set(item) - required - optional))}")
    if not isinstance(item["metric"], str) or not KEY.fullmatch(item["metric"]):
        raise ValueError(f"{where}: invalid metric name")
    if not isinstance(item["label"], str) or not 1 <= len(item["label"]) <= 80:
        raise ValueError(f"{where}: invalid label")
    if item["table"] not in ("input", "holding"):
        raise ValueError(f"{where}: table must be input (FC04) or holding (FC03)")
    kind, unit = item["type"], item["unit"]
    if not isinstance(kind, str) or kind not in V4_TYPES:
        raise ValueError(f"{where}: unknown type")
    if not isinstance(unit, str) or unit not in UNITS:
        raise ValueError(f"{where}: unknown unit")
    words = V4_TYPES[kind]
    if type(item["address"]) is not int or not 0 <= item["address"] <= 65536 - words:
        raise ValueError(f"{where}: invalid address")
    if item.get("word_order", "big") not in ("big", "little"):
        raise ValueError(f"{where}: word_order must be big or little")
    factor, offset = item.get("factor", 1), item.get("offset", 0)
    if not _number(factor) or not 0 < abs(factor) <= 1_000_000 or not _number(offset):
        raise ValueError(f"{where}: invalid factor or offset")
    if not _number(item["minimum"]) or not _number(item["maximum"]) or item["minimum"] > item["maximum"]:
        raise ValueError(f"{where}: invalid bounds")
    scale = item.get("scale_address")
    if scale is not None and (type(scale) is not int or not 0 <= scale <= 65535):
        raise ValueError(f"{where}: invalid scale_address")
    invalid = item.get("invalid", [])
    if (not isinstance(invalid, list) or len(invalid) > 8
            or any(type(v) is not int or not 0 <= v < 1 << (16 * words) for v in invalid)):
        raise ValueError(f"{where}: 'invalid' must list raw unsigned register values")
    integer = not kind.startswith("float")
    bit_offset = bit_length = None
    if "bits" in item:
        bits = item["bits"]
        if (not integer or not isinstance(bits, dict) or set(bits) != {"offset", "length"}
                or any(type(v) is not int for v in bits.values())
                or bits["offset"] < 0 or bits["length"] < 1
                or bits["offset"] + bits["length"] > 16 * words):
            raise ValueError(f"{where}: invalid bits")
        bit_offset, bit_length = bits["offset"], bits["length"]
    values = ()
    if "values" in item:
        raw = item["values"]
        if (not integer or factor != 1 or offset != 0 or scale is not None
                or not isinstance(raw, dict) or not 1 <= len(raw) <= 64
                or any(not re.fullmatch(r"-?\d{1,10}", k) for k in raw)
                or any(not isinstance(v, str) or not 1 <= len(v) <= 80 for v in raw.values())
                or len(set(raw.values())) != len(raw)):
            raise ValueError(f"{where}: invalid values")
        values = tuple((int(k), v) for k, v in raw.items())
        if len({k for k, _ in values}) != len(values):
            raise ValueError(f"{where}: duplicate values")
    device_class, state_class = _classes(where, item, unit, bool(values))
    return Register(
        metric=item["metric"], address=item["address"], words=words, kind=kind, unit=unit,
        factor=factor, minimum=item["minimum"], maximum=item["maximum"], label=item["label"],
        table=item["table"], word_order=item.get("word_order", "big"), offset=offset,
        scale_address=scale, invalid=tuple(invalid), bit_offset=bit_offset,
        bit_length=bit_length, values=values, device_class=device_class, state_class=state_class)


def _sums_v4(raw, registers: tuple[Register, ...]) -> tuple[Sum, ...]:
    if not isinstance(raw, list) or len(raw) > 32:
        raise ValueError("Invalid sums")
    numeric = {r.metric: r for r in registers if not r.values}
    result = []
    for item in raw:
        where = str(item.get("metric"))[:64] if isinstance(item, dict) else "sum"
        if (not isinstance(item, dict) or {"metric", "label", "unit", "terms"} - set(item)
                or set(item) - {"metric", "label", "unit", "terms", "device_class", "state_class"}
                or not isinstance(item["metric"], str) or not KEY.fullmatch(item["metric"])
                or not isinstance(item["label"], str) or not 1 <= len(item["label"]) <= 80
                or not isinstance(item["unit"], str) or item["unit"] not in UNITS
                or not isinstance(item["terms"], list) or not 1 <= len(item["terms"]) <= 16):
            raise ValueError(f"{where}: invalid sum")
        terms = []
        for term in item["terms"]:
            if (not isinstance(term, dict) or "metric" not in term
                    or set(term) - {"metric", "factor", "optional"}
                    or not isinstance(term["metric"], str) or term["metric"] not in numeric
                    or not _number(term.get("factor", 1)) or term.get("factor", 1) == 0
                    or type(term.get("optional", False)) is not bool):
                raise ValueError(f"{where}: sums may only use numeric registers of this profile")
            if numeric[term["metric"]].unit != item["unit"]:
                raise ValueError(f"{where}: all terms need the unit of the sum")
            terms.append((term["metric"], term.get("factor", 1), term.get("optional", False)))
        if len({t[0] for t in terms}) != len(terms):
            raise ValueError(f"{where}: duplicate term")
        device_class, state_class = _classes(where, item, item["unit"], False)
        result.append(Sum(item["metric"], item["label"], item["unit"], tuple(terms),
                          device_class, state_class))
    names = [m.metric for m in (*registers, *result)]
    if len(set(names)) != len(names):
        raise ValueError("Duplicate metric names")
    return tuple(result)


def parse_v4(data: dict) -> Profile:
    required = {"schema_version", "id", "version", "category", "protocol",
                "read_only", "registers", *METADATA}
    optional = {"defaults", "min_gateway_version", "sums"}
    if not isinstance(data, dict) or required - set(data) or set(data) - required - optional:
        raise ValueError("Unexpected or missing profile keys")
    if data["schema_version"] != 4 or data["protocol"] != "modbus" or data["read_only"] is not True:
        raise ValueError("Only read-only Modbus profile schema 4 is supported")
    _metadata(data)
    if data["category"] not in CATEGORIES:
        raise ValueError("Unsupported device category")
    minimum = data.get("min_gateway_version", "0.2.0")
    if not isinstance(minimum, str) or not VERSION.fullmatch(minimum):
        raise ValueError("Invalid min_gateway_version")
    defaults = data.get("defaults", {})
    limits = {"port": (1, 65535), "unit_id": (1, 247), "max_read": (4, 125)}
    if (not isinstance(defaults, dict) or set(defaults) - set(limits)
            or any(type(v) is not int or not limits[k][0] <= v <= limits[k][1]
                   for k, v in defaults.items())):
        raise ValueError("Invalid profile defaults")
    raw = data["registers"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= 128:
        raise ValueError("Invalid number of profile registers")
    registers = tuple(_register_v4(item) for item in raw)
    if len({r.metric for r in registers}) != len(registers):
        raise ValueError("Duplicate metric names")
    # Sharing a register is only allowed for bit fields of the identical value.
    owners = {}
    for reg in registers:
        shape = (reg.address, reg.kind, reg.word_order) if reg.bit_offset is not None else reg.metric
        for address in range(reg.address, reg.address + reg.words):
            if owners.setdefault((reg.table, address), shape) != shape:
                raise ValueError(f"{reg.metric}: Overlapping register addresses")
    for reg in registers:
        if reg.scale_address is not None and (reg.table, reg.scale_address) in owners:
            raise ValueError(f"{reg.metric}: scale_address overlaps a measurement")
    return Profile(
        registers=registers, schema_version=4, sums=_sums_v4(data.get("sums", []), registers),
        default_port=defaults.get("port", 502), default_unit_id=defaults.get("unit_id", 1),
        max_read=defaults.get("max_read", 125),
        **{k: data[k] for k in ("id", "version", "category", *METADATA)})


def decode_register(raw: list[int], register: Register, scale_raw: int | None = None) -> float | None:
    """Engineering value, or None if the device marks it invalid or out of range."""
    if len(raw) != register.words:
        return None
    if register.kind == "float32_swapped":  # schema 1 name
        kind, words = "float32", raw[::-1]
    elif register.kind in _FORMATS:
        kind, words = register.kind, raw[::-1] if register.word_order == "little" else raw
    else:
        raise ValueError("Unsupported read-only register decoder")
    packed = struct.pack(f">{len(words)}H", *words)
    unsigned = int.from_bytes(packed, "big")
    if unsigned in register.invalid:
        return None
    if register.bit_offset is not None:
        number = (unsigned >> register.bit_offset) & ((1 << register.bit_length) - 1)
    else:
        number = struct.unpack(_FORMATS[kind], packed)[0]
    if register.scale_address is not None:
        if scale_raw is None:
            return None
        exponent = struct.unpack(">h", struct.pack(">H", scale_raw))[0]
        if not -10 <= exponent <= 10:
            return None
        number *= 10.0 ** exponent
    number = float(number * register.factor + register.offset)
    if not math.isfinite(number):
        return None
    if register.minimum is not None and number < register.minimum:
        return None
    if register.maximum is not None and number > register.maximum:
        return None
    if register.values and int(number) not in dict(register.values):
        return None
    # iDM's documented Smart Grid enum has a gap: value 3 is not defined.
    # Do not publish an unknown code as a valid operating state.
    if register.metric == "heat_pump_smart_grid_status" and register.kind == "uint16" \
            and not register.values and number not in (0, 1, 2, 4):
        return None
    return number


def is_marked_invalid(raw: list[int], register: Register) -> bool:
    """The device reports "not available" with a code declared in the profile."""
    words = raw[::-1] if register.word_order == "little" else raw
    return int.from_bytes(struct.pack(f">{len(words)}H", *words), "big") in register.invalid


def value_text(number: float, register: Register) -> str | None:
    return dict(register.values).get(int(number)) if register.values else None


def check_sample(profile: Profile, sample: dict) -> None:
    """Verify recorded raw registers against readings confirmed on the device."""
    if not isinstance(sample, dict) or set(sample) != {"origin", "registers", "expected"}:
        raise ValueError("Sample needs origin, registers and expected")
    if not isinstance(sample["origin"], str) or not sample["origin"].strip():
        raise ValueError("Sample origin (device, firmware, date) is missing")
    memory = {(table, int(address)): value
              for table, content in sample["registers"].items() for address, value in content.items()}
    missing = {m.metric for m in profile.measurements} ^ set(sample["expected"])
    if missing:
        raise ValueError(f"Sample and profile differ: {', '.join(sorted(missing))}")
    decoded: dict[str, float] = {}
    unavailable: set[str] = set()

    def compare(metric: str, actual, wanted) -> None:
        same = (actual == wanted if wanted is None or isinstance(wanted, str) or actual is None
                else math.isclose(actual, wanted, rel_tol=1e-6, abs_tol=1e-6))
        if not same:
            raise ValueError(f"{metric}: decoded {actual}, expected {wanted}")

    for reg in profile.registers:
        raw = [memory[reg.table, a] for a in range(reg.address, reg.address + reg.words)]
        scale = memory.get((reg.table, reg.scale_address))
        actual, wanted = decode_register(raw, reg, scale), sample["expected"][reg.metric]
        if actual is not None:
            decoded[reg.metric] = actual
            if reg.values:
                actual = value_text(actual, reg)
        elif is_marked_invalid(raw, reg):
            unavailable.add(reg.metric)
        compare(reg.metric, actual, wanted)
    for item in profile.sums:
        compare(item.metric, item.calculate(decoded, unavailable), sample["expected"][item.metric])
