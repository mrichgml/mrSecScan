# mrSecScan Opengrep rule pack

Our own rules, run by [Opengrep](https://github.com/opengrep/opengrep) (LGPL-2.1, a community fork of Semgrep CE). The rules are part of mrSecScan and are licensed under Apache-2.0. Semgrep Registry rules are **not** used or copied: they are under the Semgrep Rules License, which is not open source (ADR 0010).

| Directory | Rules |
|---|---|
| `csharp/` | TLS certificate validation disabled (CWE-295), XXE via XmlUrlResolver/DtdProcessing.Parse (CWE-611), command injection and path traversal from console/environment/args (CWE-78, CWE-22, taint), open redirect (CWE-601), SQL built by concatenation/interpolation (CWE-89), password in a connection string (CWE-798), BinaryFormatter/SoapFormatter/NetDataContractSerializer (CWE-502), MD5/SHA-1/DES/TripleDES (CWE-327), hard-coded password/secret/API key/token (CWE-798), SSRF from console/environment/args into HttpClient or WebRequest (CWE-918, taint), JWT read without signature checks or with `RequireSignedTokens` / `ValidateIssuerSigningKey` off (CWE-347), log injection from console/environment/args (CWE-117, taint) |
| `java/` | Hard-coded credentials (CWE-798), XML parser factory without DOCTYPE disabled (CWE-611), command line built from strings (CWE-78), ObjectInputStream/XMLDecoder deserialization (CWE-502), Jackson default typing (CWE-502), MD5/SHA-1/DES (CWE-327), path traversal from request parameters/headers (CWE-22, taint), SSRF from request input into URL or HTTP client (CWE-918, taint), JWT decoded without verification, unsigned parse, or `Algorithm.none()` (CWE-347), log injection from request parameters/headers (CWE-117, taint) |
| `cpp/` | Hard-coded credentials (CWE-798), `gets` (CWE-242), `system`/`popen` with a dynamic command (CWE-78), fopen/open/file streams with a dynamic path (CWE-22), MD5/SHA-1/DES (CWE-327), libxml2 parse without XML_PARSE_NONET or with XML_PARSE_NOENT (CWE-611), CURLOPT_URL set from a dynamic value (CWE-918) |
| `rust/` | Hard-coded credentials (CWE-798), `sh -c` / `bash -c` with a dynamic command (CWE-78), SQL built with `format!` (CWE-89), TLS verification disabled (CWE-295), JWT decoded with signature checks off or `Algorithm::None` (CWE-347), log injection from environment variables and arguments (CWE-117, taint) |
| `generic/` | Private keys, AWS access key IDs and GitHub tokens in any file (CWE-321, CWE-798) |

## Writing a rule

1. Put the rule in `<language>/<name>.yaml`. The id must start with `mrsecscan.`, and `metadata` must have `cwe: CWE-n` and `mrsecscan-severity` (critical, high, medium, low, info). A unit test checks this.
2. Put a test file next to it with the same name (`<name>.cs`, `.java`, `.cpp`, `.rs`, `.txt`), marking lines with `// ruleid: <id>` (must match) and `// ok: <id>` (must not match).
3. Run `opengrep test rules/opengrep` (CI does this).
4. If the rule covers a planted defect, add it to the fixture's `expected.json` with engine `opengrep`.

Organisations can add their own rules by pointing `MRSECSCAN_OPENGREP_RULES` at another directory (copy this pack in too if you want both).
