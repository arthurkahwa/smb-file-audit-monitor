#!/usr/bin/env bash
# Leitet den Docker-Socket von util02 per SSH auf einen lokalen Unix-Socket um, damit
# Testcontainers (kein ssh://-Support) die Integrationstests auf util02 ausführt.
# Aufruf:  source src/windows/tools/util02-docker.sh   (setzt DOCKER_HOST und TESTCONTAINERS_HOST_OVERRIDE)
set -euo pipefail

SOCK="${TMPDIR:-/tmp}/sfam-util02-docker.sock"

if ! docker -H "unix://$SOCK" version >/dev/null 2>&1; then
  rm -f "$SOCK"
  ssh -fnNT -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L "$SOCK:/var/run/docker.sock" util02
  for _ in $(seq 1 20); do
    docker -H "unix://$SOCK" version >/dev/null 2>&1 && break
    sleep 0.5
  done
fi

export DOCKER_HOST="unix://$SOCK"
# Container-Ports werden auf util02 veröffentlicht, nicht auf localhost
export TESTCONTAINERS_HOST_OVERRIDE="util02.lab.local"
# Ryuk bindet den Socket auf dem Docker-Host ein, nicht den lokalen Tunnel-Pfad
export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE="/var/run/docker.sock"
echo "Docker auf util02 über $SOCK verbunden: $(docker version --format '{{.Server.Version}} {{.Server.Arch}}')"
