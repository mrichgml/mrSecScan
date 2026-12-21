# Releasing mrSecScan

A release is a git tag `vMAJOR.MINOR.PATCH` whose number matches `<Version>` in `Directory.Build.props`. Pushing that tag runs [`.github/workflows/release.yml`](../.github/workflows/release.yml). The design is [ADR 0024](adr/0024-release-images.md).

The workflow:

1. Builds `deploy/docker/server.Dockerfile` and every scanner target in `deploy/docker/scanner.Dockerfile`.
2. Pushes the images to GitHub Container Registry as `ghcr.io/<owner>/mrsecscan-server`, `mrsecscan-scanner`, `mrsecscan-scanner-base`, `mrsecscan-scanner-cpp`, `mrsecscan-scanner-dotnet`, `mrsecscan-scanner-java` and `mrsecscan-scanner-rust`. Tags are the version (`0.1.0`), the git tag (`v0.1.0`) and the commit SHA.
3. Signs each image **by digest** with cosign keyless signing (GitHub Actions OIDC). No signing key is stored in the repository.
4. Builds a CycloneDX 1.6 SBOM for each image with Syft and attests it to the same digest (`cosign attest --type cyclonedx`).
5. Writes Compose and Helm files that pin those digests, collects corresponding source for the GPL and LGPL engines, and creates a GitHub Release with those files.

Pull by digest, not by a moving tag:

```
ghcr.io/mrichgml/mrsecscan-server@sha256:<digest>
ghcr.io/mrichgml/mrsecscan-scanner@sha256:<digest>
ghcr.io/mrichgml/mrsecscan-scanner-cpp@sha256:<digest>
```

The same digest form is used for `mrsecscan-scanner-base`, `mrsecscan-scanner-dotnet`, `mrsecscan-scanner-java` and `mrsecscan-scanner-rust`.

The digests are in the GitHub Release notes and in `IMAGES.txt` on that release.

## Verify a signature

Install cosign v3.1.7 (the same pin CI uses) and check the release workflow identity:

```
cosign verify \
  --certificate-identity "https://github.com/mrichgml/mrSecScan/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/mrichgml/mrsecscan-server@sha256:<digest>

cosign verify-attestation --type cyclonedx \
  --certificate-identity "https://github.com/mrichgml/mrSecScan/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/mrichgml/mrsecscan-server@sha256:<digest>
```

Use the tag you installed. The same commands apply to every scanner image.

The CycloneDX files on the GitHub Release, one per image (`mrsecscan-server.cdx.json`, `mrsecscan-scanner.cdx.json`, and `mrsecscan-scanner-base.cdx.json` through `mrsecscan-scanner-rust.cdx.json`), are the attested SBOMs.

## Docker Compose

Download `docker-compose.yml` from the GitHub Release. It is the repository Compose file with the server and scanner images pinned to that release's digests, and without `build:` sections, so Compose pulls the signed images.

Keep `generate-env.sh` and the rest of `deploy/compose` from the same tag. From that directory:

```
./generate-env.sh > .env
docker compose -f docker-compose.yml up -d
```

Do not pass `--build`. To use a locally built image instead, set `MRSECSCAN_SERVER_IMAGE` or the matching `MRSECSCAN_SCANNER_*_IMAGE` variable.

Local development still uses `deploy/compose/docker-compose.yml` in the repository, which builds `mrsecscan-server:local`, `mrsecscan-scanner:local` and the slim scanner tags.

## Helm

Download `values.release.yaml` from the GitHub Release and pass it after your own values:

```
helm install mrsecscan deploy/helm/mrsecscan \
  -f values.release.yaml \
  --set database.host=postgres.internal --set database.passwordSecret=mrsecscan-db \
  --set apiKeys.existingSecret=mrsecscan-api-keys --set "apiKeys.names={teamcity}"
```

`values.release.yaml` sets `image.repository` to the GHCR server image and `image.digest` to that release's digest. When `image.digest` is set, the chart renders `repository@digest` and ignores the tag. The same file sets `scanner.images` to each scanner image digest. `scanner.image` stays `all` unless you choose `base`, `cpp`, `dotnet`, `java` or `rust`. Chart defaults without that file still use a local repository and tag, which is what CI loads into kind.

## Corresponding source for GPL and LGPL engines

The scanner images redistribute these engines unmodified and run them as separate processes ([ADR 0001](adr/0001-orchestrate-open-source-engines.md)). Cppcheck is in the C++ and all-in-one images. OpenJDK, SpotBugs and Find Security Bugs are in the Java and all-in-one images. Opengrep is in every scanner image:

| Component | Licence | Corresponding source we publish |
|---|---|---|
| Cppcheck | GPL-3.0-or-later | Ubuntu 24.04 source package for the `cppcheck` version inside that image |
| OpenJDK 21 | GPL-2.0-only with Classpath-exception-2.0 | Ubuntu 24.04 source package `openjdk-21` for the version inside that image |
| Opengrep | LGPL-2.1 | Source archive of the pinned Opengrep tag |
| SpotBugs | LGPL-2.1-or-later | Maven Central `spotbugs-*-sources.jar` for the pinned version |
| Find Security Bugs | LGPL-3.0 | Maven Central `findsecbugs-plugin-*-sources.jar` for the pinned version |

Each GitHub Release includes:

- `SOURCE-OFFER.md` — the list above, filled in with the versions from that build, and a written offer
- `corresponding-source/` — the archives
- `CORRESPONDING-SOURCE.SHA256` — SHA-256 of each archive

The written offer says that if an archive is missing, the project will provide the corresponding source for at least three years after the release. Ask on the GitHub repository and name the release tag and the component.

clang-tidy (Apache-2.0 WITH LLVM-exception), PMD, OSV-Scanner, the .NET SDK, Clippy and FSharpLint are not GPL or LGPL. Their licences stay in [deployment.md](deployment.md).

## Cutting a release

1. Set `<Version>` in `Directory.Build.props` to the new number and merge that change to `main`.
2. Tag the merge commit `v` plus that number, for example `v0.1.0`, and push the tag.
3. Wait for the `release` workflow. If it fails, do not reuse the tag until the packages and the GitHub Release from the failed run are removed.
4. If GHCR created the packages as private, set their visibility to public in the organisation package settings.

The workflow needs `contents: write` (GitHub Release), `packages: write` (GHCR) and `id-token: write` (keyless cosign). Those permissions are declared in the workflow file.
