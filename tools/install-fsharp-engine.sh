#!/usr/bin/env bash
# Installs the pinned FSharpLint dotnet tool (MIT) into $MRSECSCAN_TOOLS/bin
# (default ~/.mrsecscan/tools/bin). Requires the .NET SDK. Add the bin directory to PATH afterwards.
set -euo pipefail

version="${FSHARPLINT_VERSION:-0.27.2}"
tools="${MRSECSCAN_TOOLS:-$HOME/.mrsecscan/tools}"
mkdir -p "$tools/bin"

dotnet tool uninstall --tool-path "$tools/bin" dotnet-fsharplint >/dev/null 2>&1 || true
dotnet tool install --tool-path "$tools/bin" dotnet-fsharplint --version "$version"
echo "Installed FSharpLint $version. Add to PATH: export PATH=\"$tools/bin:\$PATH\""
"$tools/bin/dotnet-fsharplint" --version
