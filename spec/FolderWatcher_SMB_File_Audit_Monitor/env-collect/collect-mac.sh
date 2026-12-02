#!/usr/bin/env bash
# =============================================================================
#  SMB FILE AUDIT MONITOR — Environment Collection: macOS DEV WORKSTATION
# -----------------------------------------------------------------------------
#  READ-ONLY. Makes no changes.
#  RUN ON: the (non-domain-joined) Mac used to author the code.
#
#  HOW TO RUN:
#     chmod +x collect-mac.sh
#     ./collect-mac.sh > mac-findings.txt 2>&1
#
#  ANSWERS: Is the toolchain present? Can this Mac reach the DC over LDAPS and
#           the SQL host? Is Docker set up for the amd64-only SQL image?
# =============================================================================
set -uo pipefail
DC_HOST="${DC_HOST:-dc01.lab.local}"
SQL_HOST="${SQL_HOST:-labsql.lab.local}"
echo "=== COLLECTED $(date -Iseconds) on $(hostname) ==="
echo "(override targets: DC_HOST=... SQL_HOST=... ./collect-mac.sh)"

echo; echo "=== SECTION: host ==="
sw_vers; echo "arch: $(uname -m)"   # arm64 => SQL image runs under Rosetta
scutil --get ComputerName 2>/dev/null

echo; echo "=== SECTION: domain_membership ==="
# Expected: NOT joined. Confirms Negotiate/SSO is unavailable and the JWT/LDAPS
# path is the correct dev auth route.
dsconfigad -show 2>/dev/null || echo "  not bound to Active Directory (expected)"

echo; echo "=== SECTION: dotnet ==="
if command -v dotnet >/dev/null 2>&1; then
  echo "sdk: $(dotnet --version)"; echo "--- sdks ---"; dotnet --list-sdks
  echo "--- runtimes ---"; dotnet --list-runtimes | grep -i 'app\|netcore' | head
else echo "  *** dotnet NOT INSTALLED - required (net8.0) ***"; fi

echo; echo "=== SECTION: xcode (required for the iPad app; only the Mac can build it) ==="
xcodebuild -version 2>/dev/null || echo "  *** Xcode not installed ***"
swift --version 2>/dev/null | head -1

echo; echo "=== SECTION: docker (Testcontainers integration tests) ==="
if command -v docker >/dev/null 2>&1; then
  docker --version
  echo "server arch: $(docker info --format '{{.Architecture}}' 2>/dev/null)"
  echo "--- Rosetta check ---"
  # mssql/server is amd64-ONLY; there is no ARM64 SQL Server build and the ARM
  # -native Azure SQL Edge was retired Sept 2025. Rosetta is therefore required.
  if [ "$(uname -m)" = "arm64" ]; then
    echo "  Apple Silicon detected. Docker Desktop MUST have"
    echo "  'Use Rosetta for x86/amd64 emulation' ENABLED, and containers pinned"
    echo "  --platform=linux/amd64. Expect slower startup; raise Testcontainers timeouts."
    /usr/bin/pgrep -q oahd && echo "  rosetta daemon (oahd): running" || echo "  rosetta daemon: NOT running - run: softwareupdate --install-rosetta"
  fi
  echo "--- sql image present? ---"
  docker images 'mcr.microsoft.com/mssql/server' --format '  {{.Repository}}:{{.Tag}} ({{.Size}})' 2>/dev/null || echo "  none pulled yet"
else echo "  *** docker NOT INSTALLED - integration tests cannot run ***"; fi

echo; echo "=== SECTION: connectivity_to_dc ($DC_HOST) ==="
for p in 389 636 3268 88; do
  case $p in
    389) label="LDAP (cleartext bind - NOT acceptable from an unjoined host)";;
    636) label="LDAPS - REQUIRED for Mac dev auth";;
    3268) label="Global Catalog";;
    88) label="Kerberos (needed only for the kinit/Integrated Security route)";;
  esac
  if nc -z -G 3 "$DC_HOST" $p 2>/dev/null; then echo "  $p OPEN    - $label"
  else echo "  $p closed  - $label"; fi
done

echo; echo "=== SECTION: ldaps_certificate ==="
# A valid cert on the DC is what makes LDAPS usable from this unjoined Mac.
echo | openssl s_client -connect "${DC_HOST}:636" -showcerts 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates 2>/dev/null \
  || echo "  could not retrieve certificate - LDAPS may not be configured on the DC"

echo; echo "=== SECTION: connectivity_to_sql ($SQL_HOST:1433) ==="
nc -z -G 3 "$SQL_HOST" 1433 2>/dev/null && echo "  1433 OPEN" || echo "  1433 closed"

echo; echo "=== SECTION: kerberos_tooling (optional 'faithful' route) ==="
command -v kinit >/dev/null && echo "  kinit present" || echo "  kinit missing"
[ -f /etc/krb5.conf ] && echo "  /etc/krb5.conf exists" || echo "  /etc/krb5.conf absent (fine if using SQL auth)"

echo; echo "=== COLLECTION COMPLETE ==="
echo "Record in ENVIRONMENT.md: dotnet+Xcode versions, Rosetta state, LDAPS(636) reachable?, SQL reachable?"
