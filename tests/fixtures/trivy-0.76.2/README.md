# Real Trivy output, captured once

`trivy 0.76.2`, the version `docker/pins.env` pins, run inside `hacvsp-tools:0.1.0` on two
synthetic CycloneDX bills of materials:

```
trivy sbom --scanners vuln --format json --output <report> <sbom>
```

It reached the Trivy vulnerability database to do so: Stage 1 needs the network for that
download. The database it downloads is not pinned.

## What a report looks like

- **Top-level keys are always there:** `SchemaVersion` (2), `ArtifactType`, `ArtifactName`,
  `CreatedAt`, `ReportID`, `Trivy` (`{"Version": "0.76.2"}`).
- **`Results` is left out entirely when Trivy finds nothing.** `empty.json` is a bill of
  materials with no components: no `Results` key at all. A reader that requires a `Results`
  list reads a clean repository as a broken report.
- **With findings, `Results` is a list.** Each entry holds `Target`, `Class`, `Type`,
  `Packages` and `Vulnerabilities`. Each vulnerability holds `VulnerabilityID`, `PkgName`,
  `Severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`), `InstalledVersion`,
  `FixedVersion`, `Title` and more.
- **Exit code is 0 in both cases**, with findings and without. The exit code says nothing
  about what was found.

## Files

| File | What was run | Read by |
| --- | --- | --- |
| `version.txt` | `trivy --version` | the test that the catalogue is of the version that is pinned |
| `empty.json` | `sbom-no-components.cdx.json`: no components, so no results | `test_stage_01.py`: a clean report is GO |
| `six-in-lodash.json` | `sbom-with-lodash.cdx.json`: `lodash@4.17.15` and `left-pad@1.3.0` | `test_stage_01.py`: six vulnerabilities, all six blocking, read from `Results` |

`six-in-lodash.json` names six advisories for lodash, all at a severity Stage 1 blocks:
four at HIGH (`CVE-2020-8203`, `CVE-2021-23337`, `CVE-2026-4800`, `NSWG-ECO-516`) and two
at MEDIUM (`CVE-2020-28500`, `CVE-2025-13465`). The database changes daily, so the same
command tomorrow can give another list.

Taking the captures again: copy the two `.cdx.json` files into a directory, run the command
above on each inside the tools image, and compare the keys named here.
