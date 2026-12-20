# Deploying mrSecScan

The same container images run on a single machine (Docker Compose) and on Kubernetes (Helm), in the cloud or on-premise. Nothing depends on a cloud-only service. Decisions are in [ADR 0008](adr/0008-container-deployment.md).

| Image | Dockerfile | Contents |
|---|---|---|
| `mrsecscan-server` | `deploy/docker/server.Dockerfile` | ASP.NET Core server on the .NET 10 runtime image, non-root, port 8080 (~350 MB) |
| `mrsecscan-scanner` | `deploy/docker/scanner.Dockerfile` | CLI plus all engines: clang-tidy 18, Cppcheck 2.13, .NET 10 SDK (Roslyn analyzers), JDK 21 + Maven, SpotBugs 4.10.5 + Find Security Bugs 1.14.0, PMD 7.30.0, Clippy (Rust 1.100.1), FSharpLint 0.27.2, Opengrep 2.2.0 (SHA-256 checked against `tools/ci/opengrep.sha256`, cosign signature checked by `tools/ci/verify-opengrep.sh`), OSV-Scanner 2.8.0; non-root (~2.7 GB, mostly the SDKs needed to build scanned code) |

There is no public registry yet. Build the images yourself (from the repository root) and push them to your registry:

```
docker build -f deploy/docker/server.Dockerfile  -t registry.example.org/mrsecscan-server:0.1.0 .
docker build -f deploy/docker/scanner.Dockerfile -t registry.example.org/mrsecscan-scanner:0.1.0 .
```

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

Scan and upload with the scanner image:

```
export SCAN_DIR=/path/to/repo
docker compose run --rm scanner scan /src -o /src/mrsecscan.sarif --sbom /src/bom.cdx.json
docker compose run --rm -e MRSECSCAN_API_KEY=<key> scanner upload /src/mrsecscan.sarif \
  --server http://server:8080 --allow-http --project my-repo --branch main --sbom /src/bom.cdx.json
```

`--allow-http` is needed because the scanner talks to the server over the private Compose network. Never use it across untrusted networks.

The scanner image runs as a non-root user (uid 1654): the scanned directory must be writable by it for the output files and for C#/Java builds.

## Kubernetes: Helm

The chart is in `deploy/helm/mrsecscan`. It deploys the server; PostgreSQL should be an external or operator-managed database (any PostgreSQL 14+). Chart version 0.3.0 adds the optional autoscaler and the values schema.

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

`values.schema.json` describes every value in `values.yaml`. Helm checks installs and upgrades against it, so a misspelled key or a value of the wrong type fails before anything is applied.

Pods run as the image user 1654, non-root, with a read-only root file system, no service account token, all capabilities dropped and the `RuntimeDefault` seccomp profile. `/tmp` is an `emptyDir`. The optional development PostgreSQL pod uses the same non-root, read-only and capability-drop settings.

NetworkPolicy is on by default. The server may receive traffic on port 8080 and may send DNS, database traffic, and HTTPS (OIDC, YouTrack, webhooks). When `notifications.smtp.host` is set, the policy also allows TCP to `notifications.smtp.port`. Set `networkPolicy.ingress` to limit who can reach the server, `networkPolicy.databaseCIDRs` to limit an external database, and `networkPolicy.extraEgress` for destinations that are not on port 443. With `devPostgres`, PostgreSQL accepts port 5432 only from the server pods. kind's default CNI does not enforce NetworkPolicy; use a CNI that does in any cluster where the policy must take effect.

## Air-gapped installs

The images contain every engine, so scanning works offline except vulnerability and licence lookups (OSV.dev, deps.dev). Offline OSV database bundles are planned (see STATUS.md).

## Licences of redistributed engines

The scanner image redistributes engines under their own licences, unmodified, run as separate processes (ADR 0001): Cppcheck (GPL-3.0-or-later) and clang-tidy (Apache-2.0 WITH LLVM-exception) from Ubuntu 24.04 packages, SpotBugs (LGPL-2.1-or-later), Find Security Bugs (LGPL-3.0) and PMD (BSD-style) from Maven Central, OSV-Scanner (Apache-2.0), the .NET SDK (MIT) and OpenJDK (GPL-2.0 with Classpath Exception). Whoever publishes the image must make the corresponding source available for the GPL/LGPL components: the Ubuntu source packages (`apt-get source cppcheck`) and the `-sources` artifacts on Maven Central. A source offer will accompany published images (see STATUS.md).
