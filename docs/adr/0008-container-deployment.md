# ADR 0008: Container images, Docker Compose and Helm for deployment

**Status:** Accepted, 2026-12-19 (agent decision within the agreed plan; owner may revisit)

## Context
mrSecScan must run in the cloud or on-premise (owner requirement; architecture principle 4: containers only, no cloud-only services). Scans need several engines with pinned versions, and CI agents (TeamCity) need a reproducible way to run them.

## Decision
- Two images: `mrsecscan-server` (ASP.NET Core runtime image) and `mrsecscan-scanner` (CLI and every engine on the .NET SDK image, because the C# engine builds the scanned code). Both run as the images' non-root `app` user.
- Base images are Microsoft's official .NET images (Ubuntu 24.04), so engine packages match the CI runner (clang-tidy 18, Cppcheck 2.13). OSV-Scanner is built from source in a Go stage.
- Docker Compose for single machines: PostgreSQL on an internal network, server bound to localhost, scanner as an on-demand profile.
- A first-party Helm chart that deploys the server and expects an external PostgreSQL. A single-pod `devPostgres` exists for evaluation only. No third-party sub-charts (the Bitnami catalogue changed its distribution terms in 2025, and a dependency on it would be a supply-chain and licence risk).
- A build-time CA secret and proxy arguments support corporate TLS-inspecting proxies without leaving the CA in the images.
- CI builds both images, runs a Compose end-to-end test (scan in the scanner container, upload to the server) and installs the chart into a kind cluster.

## Consequences
- The scanner image is large (about 2.7 GB) because it carries the .NET SDK and a JDK. Per-language slim images can come later.
- Images are not yet published to a registry. Publishing (GHCR) needs: image signing (cosign), an SBOM per image, and a source offer for GPL/LGPL engines.
- The scanner currently builds untrusted code inside the container; running it without network access and with resource limits is the recommended sandbox (to be documented with the TeamCity runner).
