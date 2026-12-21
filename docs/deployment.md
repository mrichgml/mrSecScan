# Deploying mrSecScan

The same container images run on a single machine (Docker Compose) and on Kubernetes (Helm), in the cloud or on-premise. Nothing depends on a cloud-only service. Decisions are in [ADR 0008](adr/0008-container-deployment.md).

| Image | Build | Contents |
|---|---|---|
| `mrsecscan-server` | `deploy/docker/server.Dockerfile` | ASP.NET Core server on the .NET 10 runtime image, non-root, port 8080 (~350 MB) |
| `mrsecscan-scanner` | `scanner.Dockerfile`, default target `scanner` | CLI plus all engines: clang-tidy 18, Cppcheck 2.13, .NET 10 SDK (Roslyn analyzers), JDK 21 + Maven, SpotBugs 4.10.5 + Find Security Bugs 1.14.0, PMD 7.30.0, Clippy (Rust 1.100.1), FSharpLint 0.27.2, Opengrep 2.2.0 (SHA-256 checked against `tools/ci/opengrep.sha256`, cosign signature checked by `tools/ci/verify-opengrep.sh`), OSV-Scanner 2.8.0; non-root (~2.7 GB, mostly the SDKs needed to build scanned code) |
| `mrsecscan-scanner-base` | `--target scanner-base` | CLI, Opengrep, the rule pack and OSV-Scanner on the .NET 10 runtime image. No language SDK |
| `mrsecscan-scanner-cpp` | `--target scanner-cpp` | Base plus clang-tidy, Cppcheck and gcc |
| `mrsecscan-scanner-dotnet` | `--target scanner-dotnet` | .NET 10 SDK, Roslyn analyzers, FSharpLint, Opengrep and OSV-Scanner |
| `mrsecscan-scanner-java` | `--target scanner-java` | Base plus JDK 21, Maven, SpotBugs, Find Security Bugs and PMD |
| `mrsecscan-scanner-rust` | `--target scanner-rust` | Base plus Rust 1.100.1, Clippy and gcc |

The split is [ADR 0025](adr/0025-per-language-scanner-images.md). Use a slim image when the repository is one language. Use the all-in-one image when one scan must run every engine. Every scanner image runs as uid 1654.

Published releases push signed images to GHCR and pin Compose and Helm by digest. See [release.md](release.md). Until you install a release, build the images yourself (from the repository root) and push them to your registry:

```
docker build -f deploy/docker/server.Dockerfile -t registry.example.org/mrsecscan-server:0.1.0 .
docker build -f deploy/docker/scanner.Dockerfile -t registry.example.org/mrsecscan-scanner:0.1.0 .
docker build -f deploy/docker/scanner.Dockerfile --target scanner-cpp -t registry.example.org/mrsecscan-scanner-cpp:0.1.0 .
```

The same `--target` pattern builds `scanner-base`, `scanner-dotnet`, `scanner-java` and `scanner-rust`.

Behind a TLS-inspecting corporate proxy, pass the proxy's CA certificate to the build stages only (it is not left in the final images) and the proxy address:

```
docker build --secret id=extra_ca,src=/path/to/proxy-ca.pem --build-arg HTTPS_PROXY=http://proxy:3128 ...
```

## Single machine: Docker Compose

```
cd deploy/compose
./generate-env.sh > .env          # random database password and API key; the key is printed once
docker compose up -d --build
curl http://127.0.0.1:8080/health
```

- PostgreSQL 16 runs on an internal network with no published port; data is in the `pgdata` volume. Back it up with `docker compose exec postgres pg_dump -U mrsecscan mrsecscan > backup.sql`.
- The server listens on `127.0.0.1:8080` only. To reach it from other machines, put a TLS reverse proxy (Caddy, nginx, Traefik) in front, or set `MRSECSCAN_BIND` in `.env` on a trusted network.
- The server container runs read-only, with all capabilities dropped and `no-new-privileges`.
- CSAF signatures need an OpenPGP private key file. Set `CSAF_PRIVATE_KEY_FILE` to the path inside the container and mount that file read-only. See [vex.md](vex.md). On Helm, pass `MrSecScan__Csaf__PrivateKeyFile` and `MrSecScan__Csaf__Passphrase` with `extraEnv` and mount the key from a Secret.

Scan and upload with the scanner image. `scanner` is the all-in-one image. For one language, use the matching service and profile:

```
export SCAN_DIR=/path/to/repo
docker compose run --rm scanner scan /src -o /src/mrsecscan.sarif --sbom /src/bom.cdx.json
docker compose --profile cpp run --rm scanner-cpp scan /src -o /src/mrsecscan.sarif
docker compose run --rm -e MRSECSCAN_API_KEY=<key> scanner upload /src/mrsecscan.sarif \
  --server http://server:8080 --allow-http --project my-repo --branch main --sbom /src/bom.cdx.json
```

Override a pulled image with `MRSECSCAN_SCANNER_IMAGE`, `MRSECSCAN_SCANNER_CPP_IMAGE`, `MRSECSCAN_SCANNER_DOTNET_IMAGE`, `MRSECSCAN_SCANNER_JAVA_IMAGE`, `MRSECSCAN_SCANNER_RUST_IMAGE` or `MRSECSCAN_SCANNER_BASE_IMAGE`.

`--allow-http` is needed because the scanner talks to the server over the private Compose network. Never use it across untrusted networks.

The scanner image runs as a non-root user (uid 1654): the scanned directory must be writable by it for the output files and for C#/Java builds.

## Kubernetes: Helm

The chart is in `deploy/helm/mrsecscan`. It deploys the server; PostgreSQL should be an external or operator-managed database (any PostgreSQL 14+). Chart version 0.5.0 records the chosen scanner image. Chart version 0.4.0 adds `image.digest` so a published install can pull `repository@digest`. Chart version 0.3.0 added the optional autoscaler and the values schema.

```
kubectl create secret generic mrsecscan-db --from-literal=password='...'
kubectl create secret generic mrsecscan-api-keys \
  --from-literal=teamcity="$(printf '%s' "$KEY" | sha256sum | cut -d' ' -f1)"

helm install mrsecscan deploy/helm/mrsecscan \
  --set image.repository=registry.example.org/mrsecscan-server --set image.tag=0.1.0 \
  --set database.host=postgres.internal --set database.passwordSecret=mrsecscan-db \
  --set apiKeys.existingSecret=mrsecscan-api-keys --set "apiKeys.names={teamcity}" \
  --set ingress.enabled=true --set ingress.hosts[0].host=mrsecscan.example.org
```

Key values (see `values.yaml`):

| Value | Meaning |
|---|---|
| `image.digest` | When set, the Deployment pulls `image.repository@digest` and ignores `image.tag`. Release assets set this (docs/release.md) |
| `database.existingSecret` | Secret holding a full connection string (alternative to `database.host`) |
| `database.host`, `passwordSecret`, `sslMode` | Build the connection string; SSL `Require` by default |
| `apiKeys.existingSecret`, `apiKeys.names` | Secret whose keys are owner names and values are SHA-256 hashes of API keys |
| `devPostgres.enabled` | Evaluation only: a single PostgreSQL pod in the release (no backups or HA) |
| `migrateOnStartup` | Apply schema migrations at start-up (default true) |
| `ingress.*` | Ingress with TLS; terminate TLS here |
| `resources`, `devPostgres.resources` | CPU and memory requests; memory limits |
| `probes` | Readiness `/health` (database reachable); liveness and startup `/health/live` (process only) |
| `podDisruptionBudget` | Keeps the server available during voluntary disruptions (`maxUnavailable: 1` by default) |
| `networkPolicy` | Restricts pod traffic when the cluster CNI enforces NetworkPolicy |
| `notifications.*` | Webhook URL or Secret, Slack or Teams format, optional daily digest, and SMTP. All off until a URL or SMTP host is set |
| `serviceMonitor` | Optional Prometheus Operator `ServiceMonitor`; off until the server exposes a scrape path |
| `autoscaling` | Optional `HorizontalPodAutoscaler`; off by default. When enabled, the Deployment omits `replicas` and the autoscaler uses `minReplicas`, `maxReplicas` and CPU utilisation (memory utilisation is optional). CPU scaling needs the metrics server |
| `scanner.image` | Which scanner image to record: `all` (default), `base`, `cpp`, `dotnet`, `java` or `rust`. The chart does not run scans. It writes the chosen reference to a ConfigMap and to the install notes |
| `scanner.images.<name>` | Repository, tag and optional digest for each scanner image. A release `values.release.yaml` fills in the GHCR digests |

`values.schema.json` describes every value in `values.yaml`. Helm checks installs and upgrades against it, so a misspelled key or a value of the wrong type fails before anything is applied.

Pods run as the image user 1654, non-root, with a read-only root file system, no service account token, all capabilities dropped and the `RuntimeDefault` seccomp profile. `/tmp` is an `emptyDir`. The optional development PostgreSQL pod uses the same non-root, read-only and capability-drop settings.

NetworkPolicy is on by default. The server may receive traffic on port 8080 and may send DNS, database traffic, and HTTPS (OIDC, YouTrack, webhooks). When `notifications.smtp.host` is set, the policy also allows TCP to `notifications.smtp.port`. Set `networkPolicy.ingress` to limit who can reach the server, `networkPolicy.databaseCIDRs` to limit an external database, and `networkPolicy.extraEgress` for destinations that are not on port 443. With `devPostgres`, PostgreSQL accepts port 5432 only from the server pods. kind's default CNI does not enforce NetworkPolicy; use a CNI that does in any cluster where the policy must take effect.

## Air-gapped installs

The all-in-one image contains every engine. A slim image contains the engines for its language, plus Opengrep and OSV-Scanner. Vulnerability matching can run without a network once an offline database folder is copied in. Licence lookups use deps.dev, so `--offline-db` turns `--licenses` off and licence results stay incomplete unless the lock file already records a licence.

On a connected machine, download the ecosystems you scan and the CISA KEV catalogue (CC0):

```
mrsecscan download-db --ecosystems NuGet,Maven,crates.io --output /srv/mrsecscan/offline-db
```

The folder layout is the one OSV-Scanner 2.8.0 expects:

```
offline-db/
  osv-scalibr/NuGet/all.zip
  osv-scalibr/Maven/all.zip
  kev.json
  mrsecscan-offline.json
```

Ecosystem names are the OSV names (`NuGet`, `Maven`, `crates.io`, `npm`, `PyPI`, …), listed at `https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt`. Copy the folder to the air-gapped machine and scan with it:

```
mrsecscan scan . --offline-db /srv/mrsecscan/offline-db -o results.sarif --sbom bom.cdx.json
```

`--offline-db` points OSV-Scanner at that folder (`OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`), passes `--offline --no-resolve`, and loads `kev.json` when `--kev` is not set. The scan does not call OSV.dev or deps.dev. Maven transitive resolution needs the network, so offline scans see the packages in the POM or lock file, not packages resolved from a registry. Refresh the folder on the connected machine and copy it again.

With Docker Compose, mount the folder read-only:

```
docker compose run --rm -v /srv/mrsecscan/offline-db:/offline-db:ro scanner \
  scan /src --offline-db /offline-db -o /src/mrsecscan.sarif
```

The server refreshes KEV on its own. By default it downloads the CISA JSON feed every 24 hours, stores the CVE ids, and flags stored dependency findings whose CVE is on the list (raising severity one band, once). Settings:

| Setting | Default | Meaning |
|---|---|---|
| `MrSecScan__Kev__RefreshIntervalHours` | `24` | Hours between refreshes. `0` turns the scheduled job off |
| `MrSecScan__Kev__FeedUrl` | CISA JSON feed | Used when `SourceFile` is empty |
| `MrSecScan__Kev__SourceFile` | empty | Local `kev.json`. An air-gapped server reads this file and does not call the network |

Compose reads `KEV_REFRESH_HOURS` and `KEV_SOURCE_FILE`. On Helm, pass the same variables with `extraEnv`. A triager can run the job with `POST /api/kev/refresh`; `GET /api/kev` returns the stored count and fetch time. The server container is read-only, so mount the KEV file if you use `SourceFile`.

OSV publishes each advisory under the licence of its upstream source (many are CC-BY-4.0; see `https://google.github.io/osv.dev/data/`). mrSecScan does not redistribute those databases. Whoever copies a downloaded folder must keep the upstream attribution. The CISA KEV catalogue is CC0.

## Licences of redistributed engines

The scanner images redistribute engines under their own licences, unmodified, run as separate processes (ADR 0001): Cppcheck (GPL-3.0-or-later) and clang-tidy (Apache-2.0 WITH LLVM-exception) from Ubuntu 24.04 packages, SpotBugs (LGPL-2.1-or-later), Find Security Bugs (LGPL-3.0) and PMD (BSD-style) from Maven Central, Opengrep (LGPL-2.1), OSV-Scanner (Apache-2.0), the .NET SDK (MIT) and OpenJDK (GPL-2.0 with Classpath Exception). Cppcheck is in the C++ and all-in-one images. OpenJDK, SpotBugs and Find Security Bugs are in the Java and all-in-one images. Opengrep is in every scanner image. Each published release attaches the corresponding source for the GPL and LGPL engines and a written offer. See [release.md](release.md).
