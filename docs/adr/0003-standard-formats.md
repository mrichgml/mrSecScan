# ADR 0003: SARIF, CycloneDX/SPDX, VEX and CSAF at every boundary

**Status:** Proposed

## Context
Regulators, customers and tools expect standard formats; proprietary formats would lock users in and complicate compliance evidence.

## Decision
SARIF 2.1.0 for code findings; CycloneDX 1.6 JSON as primary SBOM with SPDX 2.3/3.0 export; CycloneDX VEX and OpenVEX for exploitability; CSAF 2.0 for published advisories; SPDX licence expressions everywhere.

## Consequences
Every engine adapter must emit valid SARIF (validated in tests). Internal storage may be normalised, but originals are retained for audit.
