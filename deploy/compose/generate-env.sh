#!/usr/bin/env sh
# Prints a .env file for docker-compose.yml with a random database password and API key.
# The API key itself is shown once on stderr; only its SHA-256 hash is stored in .env.
set -eu
key="$(openssl rand -hex 32)"
echo "API key (store it in your CI secrets; it is not saved): $key" >&2
cat <<ENV
POSTGRES_PASSWORD=$(openssl rand -hex 24)
MRSECSCAN_API_KEY_NAME=ci
MRSECSCAN_API_KEY_SHA256=$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)
# MRSECSCAN_BIND=127.0.0.1
# MRSECSCAN_PORT=8080
ENV
