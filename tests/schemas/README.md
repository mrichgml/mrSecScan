# Official schemas used by the tests

These files are unmodified copies of the published schemas. The tests in `tests/MrSecScan.Tests/SchemaValidationTests.cs` validate mrSecScan SARIF, CycloneDX, SPDX 2.3 and CSAF output against them. Do not edit the schema files: the OASIS notices allow copying only when the files stay unchanged, and the SPDX schema is kept byte-for-byte as published.

Checked on 2026-12-20.

| File | What | Source | SHA-256 | Licence |
|---|---|---|---|---|
| `sarif-schema-2.1.0.json` | SARIF 2.1.0, Errata 01 | https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` | OASIS copyright notice (below). Not an OSI licence. Copying is allowed if the copyright notice and the notice section stay with the copy. The file must not be modified. |
| `bom-1.6.schema.json` | CycloneDX 1.6 BOM | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json | `3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93` | Apache-2.0. See `cyclonedx-LICENSE.txt`. The schema comment says the CycloneDX JSON schema is published under Apache-2.0. |
| `spdx.schema.json` | SPDX licence identifiers referenced by the CycloneDX schema | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/spdx.schema.json | `baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e` | Apache-2.0, same CycloneDX specification repository. |
| `spdx-2.3.schema.json` | SPDX 2.3 JSON document schema | https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json | `239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b` | CC-BY-3.0. SPDX specification, SPDX Workgroup, a Linux Foundation project. License: https://creativecommons.org/licenses/by/3.0/. The file is an unmodified copy. `spdx.schema.json` above is a different file: CycloneDX's list of SPDX licence identifiers. |
| `jsf-0.82.schema.json` | JSON Signature Format schema referenced by the CycloneDX schema | https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/jsf-0.82.schema.json | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` | Apache-2.0. The schema comment says the JSON Signature Format schema is published under Apache-2.0. |
| `cyclonedx-LICENSE.txt` | Apache-2.0 text shipped with the CycloneDX specification | https://raw.githubusercontent.com/CycloneDX/specification/1.6/LICENSE | | Apache-2.0 |
| `csaf_json_schema.json` | CSAF 2.0 | https://docs.oasis-open.org/csaf/csaf/v2.0/errata01/os/schemas/csaf_json_schema.json | `29c114b35b0a30831f1674f2ab8b3ed9b2890cfeaa63b924ac6ed9d70ef44262` | OASIS copyright notice (below). Errata 01 states that this schema is unchanged from the CSAF 2.0 OS schema. Same copying terms as SARIF: unmodified copies, notice retained. |
| `cvss-v2.0.json` | CVSS 2.0 schema referenced by the CSAF schema | https://www.first.org/cvss/cvss-v2.0.json | `cd1a7c0815b7a47dc12fb7dded10622b96d562841f7bc6d2d8765c5d937a28f2` | BSD-3-Clause text inside the file. Copyright FIRST.ORG, INC. |
| `cvss-v3.0.json` | CVSS 3.0 schema referenced by the CSAF schema | https://www.first.org/cvss/cvss-v3.0.json | `b2b587e5dfa6d9a4be89e25cb593df04f14e7ffbe8fe5b167ceee17b6097d919` | BSD-3-Clause text inside the file. Copyright FIRST.ORG, INC. |
| `cvss-v3.1.json` | CVSS 3.1 schema referenced by the CSAF schema | https://www.first.org/cvss/cvss-v3.1.json | `77ff3df106e4588e2bb5c9cf0237f962c62d35c5002443c4bf7cc7ca16ee171f` | BSD-3-Clause text inside the file. Copyright FIRST.ORG, INC. |

The CVSS schemas are included so validation does not need the network. CSAF refers to them by the URLs above. Their published `$id` values add a date query string, and the tests register both forms.

## OASIS notice

The SARIF 2.1.0 Errata 01 and CSAF 2.0 documents carry this notice. The schema files are components of those works.

Copyright © OASIS Open. All Rights Reserved.

This document and translations of it may be copied and furnished to others, and derivative works that comment on or otherwise explain it or assist in its implementation may be prepared, copied, published, and distributed, in whole or in part, without restriction of any kind, provided that the above copyright notice and this section are included on all such copies and derivative works. However, this document itself may not be modified in any way, including by removing the copyright notice or references to OASIS, except as needed for the purpose of developing any document or deliverable produced by an OASIS Technical Committee (in which case the rules applicable to copyrights, as set forth in the OASIS IPR Policy, must be followed) or as required to translate it into languages other than English.

The limited permissions granted above are perpetual and will not be revoked by OASIS or its successors or assigns.

SARIF is provided under the RF on RAND Terms Mode of the OASIS IPR Policy. CSAF is provided under the Non-Assertion Mode.

`docs/open-source-policy.md` asks for data under CC0, CC-BY, public domain or an OSI licence. The OASIS notice is none of those. The schemas are vendored unmodified for offline tests, and the owner decision is recorded in `STATUS.md`.

## Validator

The tests use JsonSchema.Net 8.0.5 (MIT) and its MIT dependencies JsonPointer.Net 6.0.1, Json.More.Net 2.2.0 and Humanizer.Core 3.0.1. Later JsonSchema.Net packages declare an Open Source Maintenance Fee agreement on the NuGet binary, so this repository stays on the last release whose NuGet metadata is the MIT licence expression.

JsonSchema.Net 8 does not implement JSON Schema draft-04. The SARIF Errata 01 schema and the CVSS 2.0 and 3.0 schemas declare draft-04. The tests leave the vendored files unchanged and evaluate those schemas as draft-07. These files do not use draft-04-only keywords such as boolean `exclusiveMinimum`. CycloneDX, the CycloneDX SPDX licence-id schema, the SPDX 2.3 document schema, JSF and CVSS 3.1 are evaluated as draft-07. The CSAF schema is evaluated as draft 2020-12.
