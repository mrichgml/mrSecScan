# ADR 0024: Publish signed images to GHCR on a version tag

**Status:** Accepted, 2026-12-21 (agent decision within the agreed plan; owner may revisit)

## Context

ADR 0008 ships Dockerfiles, Compose and Helm, and left registry publication open. Architecture asks for a signed release, an SBOM per release, and digest pins. The scanner image redistributes GPL and LGPL engines, so a published image needs corresponding source. Cosign `attach sbom` is deprecated and does not sign the SBOM; `cosign attest` does.

## Decision

- A tag `v*` that matches `Directory.Build.props` runs `.github/workflows/release.yml`.
- The workflow builds `mrsecscan-server` and `mrsecscan-scanner`, pushes them to GHCR as `ghcr.io/<owner>/…`, and records the manifest digest.
- Cosign v3.1.7 signs each digest with GitHub Actions OIDC (keyless). No long-lived signing key is stored.
- Syft 1.58.0 (Apache-2.0, CI only) writes a CycloneDX 1.6 SBOM for each image. Cosign attests that SBOM to the digest. Syft stays out of the product scan path (ADR 0021).
- The same workflow writes digest-pinned Compose and Helm files and attaches them to the GitHub Release. Chart default values stay on a local tag so CI can keep loading `mrsecscan-server:ci`. `image.digest` makes the Deployment pull `repository@digest`.
- Corresponding source for Cppcheck, OpenJDK, Opengrep, SpotBugs and Find Security Bugs is downloaded, checksummed and published with the release, together with a written offer.

## Consequences

- The first packages on GHCR may be private until the owner sets their visibility to public.
- Local `docker compose up --build` is unchanged. Production installs use the release assets.
- Syft is a new CI tool and is registered in `policy/approved-components.yaml`.
