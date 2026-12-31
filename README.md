# Universal EMS – independently published profile library

This is the standalone public profile catalog for Universal EMS. Signed GitHub Releases are distributed to gateways after maintainers review and publish them.

## One-time signing setup

1. In a local clone of the new repository, install Python and `cryptography`, then execute `python scripts/release.py keygen`. This creates a private key in `.keys/signing-key.b64` and a public verification key in `.keys/public-key.b64`. **Keep the private key out of Git and backups exposed to customers.**
2. In GitHub repository **Settings → Secrets and variables → Actions**, create a repository secret `PROFILE_SIGNING_KEY_B64` containing the private key's base64 text. Save the public key for the customer gateway's `.env` (`UEM_PROFILE_PUBLIC_KEY_B64`).
3. Commit and push the reviewed profile JSON and the workflow. Run GitHub Actions **Publish signed device profiles** with version `1.0.0`. The workflow signs exactly the bytes of `bundle.json` and publishes `bundle.json` and `bundle.sig` as assets under the release tag `profiles-v1.0.0`.

The signer rejects write access, overlapping registers, invalid IDs, unknown wire decoders and malformed version tags. Universal EMS independently validates the signature against a pinned Ed25519 public key, parses each profile using its own stricter schema, and requires manual installation.

## Next versions

For a new supported device, add its reviewed `profiles/<id>.json`, list its ID in `catalog.json`, increase `catalog_version`, add tests or hardware evidence, then publish a new signed release. Each profile carries its own independent `version`. From gateway 0.2.0, installed devices keep their profile version until the new one is accepted explicitly. Older gateways block such an update. Changed content always needs a new profile `version`.

SunSpec's self-describing standard remains handled separately by its own generic adapter.

## Neue Modbus-Geräte: Schema 4

Schema 4 beschreibt beliebige lesbare Modbus-Geräte (Funktion 03 und 04). Anleitung und Feldliste stehen im Hauptrepository unter `docs/modbus-profile.md`.

Als Registerquelle dienen vorrangig die Vorlagen von EVCC. Entwürfe erzeugt `tools/evcc_to_profile.py` im Hauptrepository, die Aufzeichnung am Gerät `tools/record_sample.py`.

Zu jedem Schema-4-Profil gehört eine Aufzeichnung vom echten Gerät unter `samples/<id>.json`. Ohne sie wird kein Release gebaut. `expected` enthält die am Gerät abgelesenen Werte, `null` steht für „nicht verfügbar“:

```json
{
  "origin": "Gerät, Firmware, Datum",
  "registers": { "holding": { "100": 65535, "101": 65286 }, "input": { "0": 1 } },
  "expected": { "meter_raw_power_w": -25.0, "operating_mode": "Netzbetrieb" }
}
```

`scripts/gateway_schema/` enthält unveränderte Kopien der Prüfregeln aus dem Gateway. Regeln nur dort ändern und danach hierher kopieren.

**Vor dem ersten Release mit Schema 4** müssen alle Gateways auf 0.2.0 oder neuer sein. Ältere Versionen lehnen sonst das ganze Paket ab.

## Security and availability

- Only reviewed releases should be signed. Branch protections and workflow secret access must be restricted to maintainers.
- Do not share the Ed25519 signing key. The public key alone does not permit publishing trusted bundles.
- Do not rely on SHA-256 alone as proof of trust; the gateway verifies an Ed25519 signature over the exact release bytes.
- GitHub public releases work without credentials. Private releases are not supported by the customer updater in this first version.
- Gateways operate offline with the bundled/previously installed profiles. Checking and installing updates is always an explicit action.
- The implementation does not yet perform general model discovery, cloud credential provisioning, code-signing key rotation, or per-device migration.


## Katalog 1.1.0: Wallboxprofile

Im Katalog ist neben `idm_navigator_2` (Schema 1, Modbus TCP)
jetzt `goe_charger_api_v2` (Schema 2, read-only HTTP JSON) enthalten.

Das go-e-Profil enthält ausschließlich fest freigegebene,
nicht ausführbare Messwertzuordnungen aus der offiziellen lokalen
go-e HTTP API v2. Es kann keine Ladefreigaben oder Ladestrombefehle
auslösen. Das Universal-EMS-Backend benötigt die aktualisierte Version
aus Branch `develop`, um das neue Schema zu verstehen.

**Neues Release erstellen:** GitHub Actions →
**Publish signed device profiles** → **Run workflow** →
Branch `main`, Version `1.1.0`.
Der bestehende GitHub-Actions-Secret
`PROFILE_SIGNING_KEY_B64` wird unverändert weiterverwendet.
Nicht als `1.0.0` erneut veröffentlichen und keine Schlüssel in
Commits oder Chat-Nachrichten veröffentlichen.

Nach erfolgreichem Lauf sollte unter Releases
`profiles-v1.1.0` mit `bundle.json` und `bundle.sig`
erscheinen. Das Gateway führt signierte Updates nur nach expliziter
Freigabe aus. Bestehende, an eine Profilversion gebundene Geräte
dürfen nicht stillschweigend migriert werden.


## Shelly TopAC – vorbereitete Katalogversion 1.2.0

Das Profil `shelly_topac_rpc` beschreibt den TopAC Portable EV Charger
für die offizielle, **lokale Shelly-X-RPC-Schnittstelle**.
Es enthält 14 **lesende** Felder: Gesamtleistung, Gesamt- und
Sitzungsenergie, Gesamtstrom, aktuellen Stromgrenzwert sowie Spannung,
Strom und Leistung je Phase. Es werden nur dokumentierte
`GetStatus`-Methoden verwendet. Das zugehörige Universal-EMS-Backend
muss die Schema-3-Unterstützung aus `develop` enthalten.

**Release erst nach bestandenem CI-Test veröffentlichen:**
Actions → Publish signed device profiles → Run workflow →
Branch `main`, Version `1.2.0`.
Der vorhandene Signaturschlüssel im GitHub-Secret bleibt gültig.
Das resultierende `profiles-v1.2.0` enthält iDM, go-e und Shelly TopAC.
Die Installation im Gateway bleibt manuell und signaturgeprüft.

Hersteller-API:
https://shelly-api-docs.shelly.cloud/gen2/Devices/ShellyX/XT1/TopACPortableEVCharger/
