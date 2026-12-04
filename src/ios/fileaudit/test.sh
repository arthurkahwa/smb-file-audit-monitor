#!/bin/zsh
# Prüft die iPad-App: Kern-Tests (Swift Testing, auf dem Mac) und Build der App für den iOS-Simulator.
# Aufruf: src/ios/fileaudit/test.sh            – Kern-Tests + App-Build (kein Simulator nötig)
#         src/ios/fileaudit/test.sh <UDID>     – zusätzlich Kern-Tests auf dem angegebenen iPad-Simulator
set -euo pipefail
cd "$(dirname "$0")"

if command -v xcodegen >/dev/null; then
  xcodegen generate --quiet
fi

echo "== Kern-Tests (swift test) =="
(cd FileAuditCore && swift test)

echo "== App-Build (iOS-Simulator-SDK, Warnungen als Fehler) =="
xcodebuild build \
  -project FileAudit.xcodeproj \
  -scheme FileAudit \
  -destination "generic/platform=iOS Simulator" \
  -derivedDataPath build/DerivedData \
  CODE_SIGNING_ALLOWED=NO \
  -quiet

if [[ -n "${1:-}" ]]; then
  echo "== Tests auf dem iPad-Simulator $1 =="
  xcodebuild test \
    -project FileAudit.xcodeproj \
    -scheme FileAudit \
    -destination "platform=iOS Simulator,id=$1" \
    -derivedDataPath build/DerivedData \
    CODE_SIGNING_ALLOWED=NO \
    -quiet
fi

echo "OK"
