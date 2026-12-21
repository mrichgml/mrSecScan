# ADR 0025: Per-language scanner images, with the all-in-one image kept

**Status:** Accepted, 2026-12-21 (agent decision within the agreed plan; owner may revisit)

## Context

ADR 0008 ships one scanner image with every engine. That image is about 2.7 GB because it carries the .NET SDK, a JDK and the Rust toolchain. A C++ build does not need those SDKs. ADR 0024 publishes the all-in-one image to GHCR.

## Decision

- One Dockerfile, `deploy/docker/scanner.Dockerfile`, builds six scanner images. The default last stage stays the all-in-one image `mrsecscan-scanner`.
- `mrsecscan-scanner-base` carries the CLI, Opengrep, the rule pack and OSV-Scanner on the .NET 10 runtime image. It is enough for an SBOM, licence and Opengrep scan.
- `mrsecscan-scanner-cpp`, `mrsecscan-scanner-java` and `mrsecscan-scanner-rust` start from that base and add the matching toolchain. `mrsecscan-scanner-dotnet` uses the .NET 10 SDK image and adds FSharpLint, because C# and F# scans build the project.
- The runtime image includes the `dotnet` host and no SDK. The Roslyn adapter treats an install as available only when that host belongs to an SDK.
- Compose keeps the `scanner` service on the all-in-one image and adds profile-gated services for the other images. Each service reads its own image variable.
- The Helm chart still deploys only the server. `scanner.image` chooses `all`, `base`, `cpp`, `dotnet`, `java` or `rust`, and the chart records the chosen reference in a ConfigMap and in NOTES.
- The TeamCity meta-runner keeps the scanner image as a text parameter, so a registry path still works, and adds a flavour parameter that names the matching image.
- A release builds, pushes, signs and attests an SBOM for every scanner image, the same way it already does for the all-in-one image. Corresponding source is collected from every published scanner image that contains the GPL or LGPL package.

## Consequences

- A language build pulls a smaller image. Mixed-language repositories still use the all-in-one image.
- CI builds every scanner image. The deploy job takes longer than a single all-in-one build.
- The base, C++, Java and Rust images cannot run the Roslyn or FSharpLint engines. The .NET image cannot run the C++, Java or Rust engines.
