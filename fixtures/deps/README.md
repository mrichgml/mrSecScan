# Dependency fixtures (intentionally vulnerable)

Manifests and lock files that pin known-vulnerable package versions, used to test SBOM generation and
known-vulnerability matching. Nothing here is built or run.

| File | Package | Known issue |
|---|---|---|
| `maven/pom.xml` | org.apache.logging.log4j:log4j-core 2.14.1 | CVE-2021-44228 (Log4Shell), in CISA KEV |
| `nuget/packages.lock.json` | Newtonsoft.Json 12.0.1 | GHSA-5crp-9r3c-p9vr (stack overflow DoS), fixed in 13.0.1 |
