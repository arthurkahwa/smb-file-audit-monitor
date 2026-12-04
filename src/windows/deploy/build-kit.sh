#!/usr/bin/env bash
# Baut das Installations-Kit für install-all.ps1 (auf dem Mac oder in CI):
#   <ziel>/install-all.ps1, install-service.ps1, lib/, smoke-test.ps1, verify-smoke-test.ps1, deployment.example.psd1,
#   watcher/ und webapp/ (self-contained win-x64, keine .NET-Runtime auf dem Zielhost nötig),
#   sql/init-database.sql, sql/migrations/*.sql, sql/smoke-ledger-rows.sql, VERSION (Git-Stand).
# Das Kit enthält keine Geheimnisse und keine umgebungsspezifischen Werte; das Manifest wird daneben gelegt.
#
# Aufruf: src/windows/deploy/build-kit.sh [ziel]   (Standard: out/kit)
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
win="$repo/src/windows"
out="${1:-$repo/out/kit}"

rm -rf "$out"
mkdir -p "$out/lib" "$out/sql/migrations"

dotnet publish "$win/SmbFileAuditMonitor.WatcherService" -c Release -r win-x64 --self-contained true -o "$out/watcher" -nologo -v quiet
dotnet publish "$win/SmbFileAuditMonitor.WebApp" -c Release -r win-x64 --self-contained true -o "$out/webapp" -nologo -v quiet

cp "$win/deploy/install-all.ps1" "$win/deploy/install-service.ps1" "$win/deploy/smoke-test.ps1" \
   "$win/deploy/verify-smoke-test.ps1" "$win/deploy/deployment.example.psd1" "$out/"
cp "$win/deploy/lib/"*.ps1 "$out/lib/"
cp "$win/sql/init-database.sql" "$out/sql/"
cp "$win/sql/migrations/"*.sql "$out/sql/migrations/"
cp "$win/deploy/sql/smoke-ledger-rows.sql" "$out/sql/"
git -C "$repo" describe --always --dirty > "$out/VERSION"

[[ -f "$out/watcher/SmbFileAuditMonitor.WatcherService.exe" ]] || { echo "[build-kit] FEHLER: Watcher fehlt" >&2; exit 1; }
[[ -f "$out/webapp/web.config" ]] || { echo "[build-kit] FEHLER: web.config der Web-App fehlt" >&2; exit 1; }
echo "[build-kit] Kit erstellt: $out ($(cat "$out/VERSION"))"
