# mrSecScan scanner images: the CLI plus a chosen set of engines, at pinned versions.
# Build from the repository root. The last stage is the all-in-one image, so the
# historical command still works:
#   docker build -f deploy/docker/scanner.Dockerfile -t mrsecscan-scanner .
# Slim images use an earlier target:
#   docker build -f deploy/docker/scanner.Dockerfile --target scanner-base   -t mrsecscan-scanner-base .
#   docker build -f deploy/docker/scanner.Dockerfile --target scanner-cpp    -t mrsecscan-scanner-cpp .
#   docker build -f deploy/docker/scanner.Dockerfile --target scanner-dotnet -t mrsecscan-scanner-dotnet .
#   docker build -f deploy/docker/scanner.Dockerfile --target scanner-java   -t mrsecscan-scanner-java .
#   docker build -f deploy/docker/scanner.Dockerfile --target scanner-rust   -t mrsecscan-scanner-rust .
# Scan the current directory:
#   docker run --rm -v "$PWD:/src" mrsecscan-scanner scan /src -o /src/mrsecscan.sarif
# Behind a TLS-inspecting proxy, pass its CA certificate (PEM) for the build stages only:
#   docker build --secret id=extra_ca,src=/path/to/proxy-ca.crt ...
#
# The engines run as separate processes inside the container (ADR 0001); GPL/LGPL engines are
# installed unmodified from Ubuntu packages and Maven Central. See docs/deployment.md for the
# licence and source-availability notes, and ADR 0025 for the image split.
ARG DOTNET_VERSION=10.0
ARG GO_VERSION=1.27
ARG OSV_SCANNER_VERSION=v2.8.0
ARG OPENGREP_VERSION=v2.2.0
ARG COSIGN_VERSION=v3.1.7
ARG RUST_VERSION=1.100.1
ARG FSHARPLINT_VERSION=0.27.2

FROM golang:${GO_VERSION} AS osv
ARG OSV_SCANNER_VERSION
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && CGO_ENABLED=0 GOBIN=/out go install github.com/google/osv-scanner/v2/cmd/osv-scanner@${OSV_SCANNER_VERSION}

FROM golang:${GO_VERSION} AS opengrep
ARG OPENGREP_VERSION
ARG COSIGN_VERSION
# Opengrep (LGPL-2.1) static Linux binary from the project's GitHub release.
# The SHA-256 pins and the cosign identity live in tools/ci. cosign is used only in this stage.
COPY tools/ci/opengrep.sha256 tools/ci/opengrep.sig.sha256 tools/ci/opengrep.cert.sha256 tools/ci/opengrep-cosign-identity tools/ci/cosign.sha256 tools/ci/verify-opengrep.sh /tmp/ci/
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && curl -fsSL -o /tmp/cosign "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64" \
 && echo "$(tr -d '[:space:]' < /tmp/ci/cosign.sha256)  /tmp/cosign" | sha256sum -c - \
 && chmod +x /tmp/cosign \
 && base="https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/opengrep_linux_x86" \
 && curl -fsSL -o /out-opengrep "$base" \
 && curl -fsSL -o /tmp/opengrep.sig "$base.sig" \
 && curl -fsSL -o /tmp/opengrep.cert "$base.cert" \
 && PATH="/tmp:$PATH" /tmp/ci/verify-opengrep.sh /out-opengrep /tmp/opengrep.sig /tmp/opengrep.cert \
 && chmod +x /out-opengrep && /out-opengrep --version

FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS build
WORKDIR /src
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
COPY . .
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && dotnet restore src/MrSecScan.Cli --locked-mode \
 && dotnet publish src/MrSecScan.Cli -c Release --no-restore -o /app

# Shared runtime for images that do not build C# or F# code. The .NET runtime runs the
# framework-dependent CLI. It includes the `dotnet` host and no SDK, so Roslyn stays unavailable.
FROM mcr.microsoft.com/dotnet/runtime:${DOTNET_VERSION} AS scanner-runtime
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 \
    MRSECSCAN_TOOLS=/opt/mrsecscan/tools \
    PATH="/opt/mrsecscan/tools/bin:/opt/mrsecscan/cli:${PATH}"
COPY --from=osv /out/osv-scanner /usr/local/bin/osv-scanner
COPY --from=opengrep /out-opengrep /usr/local/bin/opengrep
COPY --from=build /app /opt/mrsecscan/cli
RUN ln -s /opt/mrsecscan/cli/mrsecscan /usr/local/bin/mrsecscan

FROM scanner-runtime AS scanner-base
LABEL org.opencontainers.image.title="mrsecscan-scanner-base" \
      org.opencontainers.image.source="https://github.com/mrichgml/mrSecScan" \
      org.opencontainers.image.licenses="Apache-2.0"
USER root
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates --fresh > /dev/null \
 && mrsecscan engines
USER $APP_UID
WORKDIR /src
ENTRYPOINT ["mrsecscan"]
CMD ["--help"]

FROM scanner-base AS scanner-cpp
LABEL org.opencontainers.image.title="mrsecscan-scanner-cpp"
USER root
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends clang-tidy cppcheck gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates --fresh > /dev/null \
 && mrsecscan engines
USER $APP_UID

FROM scanner-base AS scanner-java
LABEL org.opencontainers.image.title="mrsecscan-scanner-java"
USER root
COPY tools/ /opt/mrsecscan/src-tools/
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends openjdk-21-jdk-headless maven git ca-certificates \
 && if [ -n "${HTTPS_PROXY:-}" ]; then hp="${HTTPS_PROXY#*://}"; hp="${hp%/}"; export MAVEN_OPTS="-Dhttps.proxyHost=${hp%:*} -Dhttps.proxyPort=${hp##*:}"; fi \
 && /opt/mrsecscan/src-tools/install-java-engines.sh \
 && chmod -R a+rX /opt/mrsecscan/tools \
 && rm -rf /root/.m2 /var/lib/apt/lists/* /opt/mrsecscan/src-tools \
 && rm -f /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates --fresh > /dev/null \
 && mrsecscan engines
USER $APP_UID

FROM scanner-base AS scanner-rust
ARG RUST_VERSION=1.100.1
LABEL org.opencontainers.image.title="mrsecscan-scanner-rust"
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH="/usr/local/cargo/bin:/opt/mrsecscan/tools/bin:/opt/mrsecscan/cli:${PATH}"
USER root
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev curl ca-certificates \
 && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup.sh \
 && sh /tmp/rustup.sh -y --default-toolchain "${RUST_VERSION}" --profile minimal --component clippy --no-modify-path \
 && cargo clippy --version \
 && chmod -R a+rX /usr/local/rustup /usr/local/cargo \
 && rm -rf /var/lib/apt/lists/* /tmp/rustup.sh \
 && rm -f /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates --fresh > /dev/null \
 && mrsecscan engines
# Cargo's registry cache must be writable; the toolchain itself stays in /usr/local.
ENV CARGO_HOME=/tmp/cargo
RUN mkdir -p /tmp/cargo && chmod 1777 /tmp/cargo
USER $APP_UID

# C# and F# builds need the SDK. This image leaves out the C++, Java and Rust toolchains.
FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS scanner-dotnet
ARG FSHARPLINT_VERSION=0.27.2
LABEL org.opencontainers.image.title="mrsecscan-scanner-dotnet" \
      org.opencontainers.image.source="https://github.com/mrichgml/mrSecScan" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 \
    MRSECSCAN_TOOLS=/opt/mrsecscan/tools \
    PATH="/opt/mrsecscan/tools/bin:/opt/mrsecscan/cli:${PATH}"
COPY --from=osv /out/osv-scanner /usr/local/bin/osv-scanner
COPY --from=opengrep /out-opengrep /usr/local/bin/opengrep
COPY --from=build /app /opt/mrsecscan/cli
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && dotnet tool install --tool-path /opt/mrsecscan/tools/bin dotnet-fsharplint --version "${FSHARPLINT_VERSION}" \
 && /opt/mrsecscan/tools/bin/dotnet-fsharplint --version \
 && chmod -R a+rX /opt/mrsecscan/tools \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates --fresh > /dev/null \
 && ln -s /opt/mrsecscan/cli/mrsecscan /usr/local/bin/mrsecscan \
 && mrsecscan engines
USER $APP_UID
WORKDIR /src
ENTRYPOINT ["mrsecscan"]
CMD ["--help"]

# All-in-one image. Kept as the default scanner so existing Compose, TeamCity and docs keep working.
# The SDK is the runtime base because the C# engine builds the scanned solution with Roslyn analyzers.
FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS scanner
ARG RUST_VERSION=1.100.1
ARG FSHARPLINT_VERSION=0.27.2
LABEL org.opencontainers.image.title="mrsecscan-scanner" \
      org.opencontainers.image.source="https://github.com/mrichgml/mrSecScan" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 \
    MRSECSCAN_TOOLS=/opt/mrsecscan/tools \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH="/usr/local/cargo/bin:/opt/mrsecscan/tools/bin:/opt/mrsecscan/cli:${PATH}"
COPY tools/ /opt/mrsecscan/src-tools/
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends clang-tidy cppcheck openjdk-21-jdk-headless maven git gcc libc6-dev curl ca-certificates \
 && if [ -n "${HTTPS_PROXY:-}" ]; then hp="${HTTPS_PROXY#*://}"; hp="${hp%/}"; export MAVEN_OPTS="-Dhttps.proxyHost=${hp%:*} -Dhttps.proxyPort=${hp##*:}"; fi \
 && /opt/mrsecscan/src-tools/install-java-engines.sh \
 && curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/rustup.sh \
 && sh /tmp/rustup.sh -y --default-toolchain "${RUST_VERSION}" --profile minimal --component clippy --no-modify-path \
 && cargo clippy --version \
 && dotnet tool install --tool-path /opt/mrsecscan/tools/bin dotnet-fsharplint --version "${FSHARPLINT_VERSION}" \
 && /opt/mrsecscan/tools/bin/dotnet-fsharplint --version \
 && chmod -R a+rX /usr/local/rustup /usr/local/cargo /opt/mrsecscan/tools \
 && rm -rf /root/.m2 /var/lib/apt/lists/* /opt/mrsecscan/src-tools /tmp/rustup.sh \
 && rm -f /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates --fresh > /dev/null
COPY --from=osv /out/osv-scanner /usr/local/bin/osv-scanner
COPY --from=opengrep /out-opengrep /usr/local/bin/opengrep
COPY --from=build /app /opt/mrsecscan/cli
RUN ln -s /opt/mrsecscan/cli/mrsecscan /usr/local/bin/mrsecscan \
 && mrsecscan engines
# Run as the image's built-in non-root user. Mount the code to scan at /src.
# Cargo's registry cache must be writable; the toolchain itself stays in /usr/local.
ENV CARGO_HOME=/tmp/cargo
RUN mkdir -p /tmp/cargo && chmod 1777 /tmp/cargo
USER $APP_UID
WORKDIR /src
ENTRYPOINT ["mrsecscan"]
CMD ["--help"]
