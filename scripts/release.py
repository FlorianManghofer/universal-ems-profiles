#!/usr/bin/env python3
"""Standalone, offline builder for signed Universal EMS profile releases.

Run this from the root of the dedicated universal-ems-profiles repository.
Only reviewed read-only JSON is allowed into releases; signing key never
belongs in a repository or release artifact.
"""
import argparse
import base64
import json
import os
import re
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway_schema.http_profiles import load_http_profile
from gateway_schema.modbus_schema import check_sample, parse_v1, parse_v4
from gateway_schema.shelly_profiles import load_shelly_profile


PARSERS = {1: parse_v1, 2: load_http_profile, 3: load_shelly_profile, 4: parse_v4}


def validate_profile(identifier: str) -> dict:
    """Apply exactly the rules of the gateway, so no signed profile is rejected there."""
    path = Path("profiles") / (identifier + ".json")
    if not path.is_file() or path.stat().st_size > 64_000:
        raise SystemExit(f"Missing/oversized profile: {identifier}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        schema = data.get("schema_version")
        if type(schema) is not int or schema not in PARSERS:
            raise ValueError("Unsupported profile schema")
        parsed = PARSERS[schema](data)
        if parsed.id != identifier:
            raise ValueError("Profile ID does not match file name")
        if schema == 4:
            sample = Path("samples") / (identifier + ".json")
            if not sample.is_file():
                raise ValueError(f"Recorded device readings missing: {sample}")
            check_sample(parsed, json.loads(sample.read_text(encoding="utf-8")))
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise SystemExit(f"{identifier}: {exc!r}") from None
    return data


def build(version: str) -> None:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise SystemExit("Version must be semantic version x.y.z")
    manifest = json.loads(Path("catalog.json").read_text(encoding="utf-8"))
    if (manifest.get("schema_version") != 1 or manifest.get("catalog_version") != version
            or not isinstance(manifest.get("profiles"), list)
            or not manifest["profiles"] or len(set(manifest["profiles"])) != len(manifest["profiles"])):
        raise SystemExit("Invalid or mismatched catalog version")
    profiles = {}
    for identifier in manifest["profiles"]:
        if not isinstance(identifier, str) or not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", identifier):
            raise SystemExit("Invalid profile identifier")
        profiles[identifier] = validate_profile(identifier)

    payload = {"format": 1, "catalog_version": version, "profiles": profiles}
    bundle = (json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    if len(bundle) > 512_000:
        raise SystemExit("Bundle exceeds size limit")
    key_b64 = os.getenv("PROFILE_SIGNING_KEY_B64", "")
    try:
        raw = base64.b64decode(key_b64, validate=True)
        if len(raw) != 32:
            raise ValueError()
        private = Ed25519PrivateKey.from_private_bytes(raw)
    except Exception:
        raise SystemExit("Missing/invalid PROFILE_SIGNING_KEY_B64 GitHub Actions secret") from None
    destination = Path("dist")
    destination.mkdir(exist_ok=True)
    (destination / "bundle.json").write_bytes(bundle)
    (destination / "bundle.sig").write_text(
        base64.b64encode(private.sign(bundle)).decode("ascii") + "\n", encoding="ascii")
    print("Signed profiles-v" + version + " (" + str(len(profiles)) + " profiles)")


def keygen() -> None:
    private = Ed25519PrivateKey.generate()
    secret = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    directory = Path(".keys")
    directory.mkdir(exist_ok=True, mode=0o700)
    secret_path = directory / "signing-key.b64"
    with secret_path.open("x", encoding="ascii") as fd:
        os.chmod(secret_path, 0o600)
        fd.write(base64.b64encode(secret).decode("ascii") + "\n")
    (directory / "public-key.b64").write_text(
        base64.b64encode(public).decode("ascii") + "\n", encoding="ascii")
    print("Private key created in .keys/signing-key.b64. Store it in GitHub Actions secret PROFILE_SIGNING_KEY_B64.")
    print("Public key in .keys/public-key.b64 must be pinned in Universal EMS UEM_PROFILE_PUBLIC_KEY_B64.")
    print("Never commit or publish the private signing key.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["keygen", "build"])
    parser.add_argument("--version")
    args = parser.parse_args()
    if args.operation == "keygen":
        keygen()
    elif args.version:
        build(args.version)
    else:
        parser.error("--version is required for build")
