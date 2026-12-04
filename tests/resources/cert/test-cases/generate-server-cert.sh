#!/usr/bin/env bash
#
# Regenerates the self-signed certificate the test servers present for LDAPS and StartTLS.
#
# It only has to load, as test clients never validate it. Each run replaces both files.
#
set -euo pipefail
cd "$(dirname "$0")"

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout server.key -out server.crt -days 36500 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
