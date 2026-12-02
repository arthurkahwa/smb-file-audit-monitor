#!/usr/bin/env bash
# =============================================================================
#  SMB FILE AUDIT MONITOR — Environment Collection: UBUNTU DOCKER SQL HOST (DEV)
# -----------------------------------------------------------------------------
#  READ-ONLY. Makes no changes.
#  RUN ON: the Ubuntu Server hosting the development SQL Server container.
#
#  HOW TO RUN:
#     chmod +x collect-dockerhost.sh
#     ./collect-dockerhost.sh > dockerhost-findings.txt 2>&1
#     # if your user is not in the docker group:
#     sudo ./collect-dockerhost.sh > dockerhost-findings.txt 2>&1
#
#  ANSWERS: Is data on named volumes (or one 'docker rm' from gone)? Is the image
#           tag pinned? Which edition (MSSQL_PID)? Who is in the docker group
#           (= effectively root over the database files)?
# =============================================================================
set -uo pipefail
echo "=== COLLECTED $(date -Is) on $(hostname) ==="

echo; echo "=== SECTION: host ==="
. /etc/os-release 2>/dev/null && echo "os: $PRETTY_NAME"
echo "kernel: $(uname -r)   arch: $(uname -m)"
echo "cpus: $(nproc)   mem: $(free -h | awk '/^Mem:/{print $2}')"
echo "timesync:"; timedatectl 2>/dev/null | sed 's/^/  /'

echo; echo "=== SECTION: docker ==="
if ! command -v docker >/dev/null 2>&1; then echo "docker: NOT INSTALLED"; else
  docker --version
  echo "storage driver: $(docker info --format '{{.Driver}}' 2>/dev/null)"
fi

echo; echo "=== SECTION: docker_group_members (EFFECTIVELY ROOT over the DB files) ==="
# Anyone here can 'docker exec', mount volumes, or replace the image - i.e. edit
# database files directly. Must be treated as DBA-equivalent: named, reviewed, logged.
getent group docker || echo "  (no docker group)"

echo; echo "=== SECTION: sql_containers ==="
docker ps -a --filter "ancestor=mcr.microsoft.com/mssql/server" \
  --format 'name={{.Names}} image={{.Image}} status={{.Status}} ports={{.Ports}}' 2>/dev/null
echo "--- all containers ---"
docker ps -a --format 'name={{.Names}} image={{.Image}} status={{.Status}}' 2>/dev/null

CID=$(docker ps -q --filter "ancestor=mcr.microsoft.com/mssql/server" 2>/dev/null | head -1)
if [ -n "${CID:-}" ]; then
  echo; echo "=== SECTION: container_detail ($CID) ==="
  echo "image (pinned tag? ':latest' is a defect for an audit system):"
  docker inspect -f '  {{.Config.Image}}' "$CID"
  echo "restart policy:"; docker inspect -f '  {{.HostConfig.RestartPolicy.Name}}' "$CID"
  echo "privileged (should be false):"; docker inspect -f '  {{.HostConfig.Privileged}}' "$CID"
  echo "read-only rootfs:"; docker inspect -f '  {{.HostConfig.ReadonlyRootfs}}' "$CID"

  echo; echo "--- MOUNTS (data + audit MUST be named volumes or bind mounts) ---"
  docker inspect -f '{{range .Mounts}}  type={{.Type}} src={{.Source}} dst={{.Destination}} rw={{.RW}}{{"\n"}}{{end}}' "$CID"
  if ! docker inspect -f '{{range .Mounts}}{{.Destination}}{{"\n"}}{{end}}' "$CID" | grep -q '/var/opt/mssql'; then
    echo "  *** WARNING: /var/opt/mssql is NOT mounted - data lives in the container writable layer."
    echo "      A 'docker rm' destroys the database AND the audit trail. ***"
  fi

  echo; echo "--- ENVIRONMENT (edition + collation; secrets redacted) ---"
  docker inspect -f '{{range .Config.Env}}  {{.}}{{"\n"}}{{end}}' "$CID" \
    | sed -E 's/(PASSWORD|SA_PASSWORD|PID)=.*/\1=<redacted-see-note>/I'
  echo "  NOTE: MSSQL_PID must MATCH PRODUCTION'S EDITION. Developer edition has"
  echo "        Enterprise features; building against them fails if prod is Standard."
  echo "  MSSQL_COLLATION must equal the production collation (EventKey dedup depends on it)."

  echo; echo "--- resource limits ---"
  docker inspect -f '  memory={{.HostConfig.Memory}} cpus={{.HostConfig.NanoCpus}}' "$CID"
fi

echo; echo "=== SECTION: volumes ==="
docker volume ls 2>/dev/null

echo; echo "=== SECTION: cifs_mounts (WORM share mounted here?) ==="
mount | grep -i cifs || echo "  (none)"

echo; echo "=== SECTION: listening_ports ==="
(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep -E '1433|LISTEN' | head -20

echo; echo "=== SECTION: firewall ==="
sudo ufw status 2>/dev/null || echo "  (ufw unavailable or needs sudo)"

echo; echo "=== COLLECTION COMPLETE ==="
echo "Record in ENVIRONMENT.md: volumes mounted?, image tag pinned?, MSSQL_PID, MSSQL_COLLATION, docker group members."
