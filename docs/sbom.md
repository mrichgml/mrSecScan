# SBOM formats

mrSecScan writes a CycloneDX 1.6 JSON SBOM by default and can export the same inventory as SPDX 2.3 JSON. CycloneDX stays the stored format, because NOTICE, evidence packs and the CycloneDX vulnerabilities section read it. See [ADR 0003](adr/0003-standard-formats.md) and [ADR 0006](adr/0006-sbom-and-sca.md).

## CLI

```
mrsecscan scan . -o results.sarif --sbom bom.cdx.json
mrsecscan scan . -o results.sarif --sbom bom.spdx.json --sbom-format spdx
```

`--sbom-format` accepts `cyclonedx` or `spdx` and needs `--sbom`. The default is `cyclonedx`. Both writers use the component inventory from the scan. The CLI still prints the NTIA/CISA minimum-elements check, including the dependency-graph gap.

## Server

The server stores the SBOM with the scan as CycloneDX JSON.

| Request | Result |
|---|---|
| `GET /api/scans/{id}/sbom` | Stored CycloneDX (`application/vnd.cyclonedx+json`) |
| `GET /api/scans/{id}/sbom?format=cyclonedx` | Same stored CycloneDX document |
| `GET /api/scans/{id}/sbom?format=spdx` | SPDX 2.3 JSON converted from the stored CycloneDX (`application/spdx+json`) |

Any other `format` value is a validation error. A scan with no SBOM returns 404.

Upload accepts CycloneDX or SPDX 2.3 JSON in the scan `sbom` field. An SPDX upload is converted to CycloneDX before it is stored, so NOTICE and the evidence pack keep reading one format. The SPDX package list, purls, versions and licences are kept. Known-vulnerability details that exist only in a CycloneDX vulnerabilities section are not present in an SPDX upload.

## What the SPDX document contains

`SpdxWriter` (`src/MrSecScan.Core/Sbom/SpdxWriter.cs`) writes:

- SPDX 2.3, `dataLicense` `CC0-1.0`, document id `SPDXRef-DOCUMENT`
- one root package for the scanned product, plus one package per component
- the package URL as an `externalRefs` entry (`PACKAGE-MANAGER` / `purl`)
- declared and concluded licence, or `NOASSERTION` when the licence is unknown
- `filesAnalyzed: false`, because the scan does not inventory files inside each package
- `DESCRIBES` relationships from the document to those packages

The document does not invent `DEPENDS_ON` edges. The dependency graph is still a recorded gap. Known vulnerabilities stay in the CycloneDX SBOM and in VEX. Development and test dependencies are marked in the package comment (`CycloneDX scope: excluded`).

## Schema tests

`tests/MrSecScan.Tests/SchemaValidationTests.cs` validates SPDX writer output, CycloneDX-to-SPDX conversion, and the SPDX upload round trip against the official SPDX 2.3 JSON schema vendored at `tests/schemas/spdx-2.3.schema.json`. Licence notes for that file are in `tests/schemas/README.md`.
