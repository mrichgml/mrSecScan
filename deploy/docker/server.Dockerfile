# mrSecScan server image. Build from the repository root:
#   docker build -f deploy/docker/server.Dockerfile -t mrsecscan-server .
# Behind a TLS-inspecting proxy, pass its CA certificate (PEM) for the build stages only:
#   docker build --secret id=extra_ca,src=/path/to/proxy-ca.crt ...
ARG DOTNET_VERSION=10.0

FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS build
WORKDIR /src
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
COPY Directory.Build.props MrSecScan.slnx ./
COPY src/MrSecScan.Core/*.csproj src/MrSecScan.Core/packages.lock.json src/MrSecScan.Core/
COPY src/MrSecScan.Server/*.csproj src/MrSecScan.Server/packages.lock.json src/MrSecScan.Server/
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then cp /run/secrets/extra_ca /usr/local/share/ca-certificates/extra-ca.crt && update-ca-certificates; fi \
 && dotnet restore src/MrSecScan.Server --locked-mode
COPY src/MrSecScan.Core/ src/MrSecScan.Core/
COPY src/MrSecScan.Server/ src/MrSecScan.Server/
RUN dotnet publish src/MrSecScan.Server -c Release --no-restore -o /app

FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_VERSION}
LABEL org.opencontainers.image.title="mrsecscan-server" \
      org.opencontainers.image.source="https://github.com/mrichgml/mrSecScan" \
      org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /app
COPY --from=build /app ./
# Run as the image's built-in non-root user.
USER $APP_UID
ENV ASPNETCORE_HTTP_PORTS=8080 \
    DOTNET_RUNNING_IN_CONTAINER=true
EXPOSE 8080
ENTRYPOINT ["dotnet", "MrSecScan.Server.dll"]
