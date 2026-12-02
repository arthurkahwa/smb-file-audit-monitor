#!/usr/bin/env bash
# Führt ein SQL-Skript gegen die Ledger-Datenbank einer Testumgebung aus: per SSH auf dem Docker-Host, dort mit
# sqlcmd aus einem kurzlebigen Container (mcr.microsoft.com/mssql/server:2022-latest, --network host).
#
# Aufruf:
#   labsql.sh [-H ssh-host] [-e env-datei] [-v NAME=WERT]... [-p NAME[=QUELLE]]... <sql-datei>
#
#   -H  SSH-Host des Docker-Hosts (sonst LABSQL_SSH_HOST aus Umgebung oder env-Datei)
#   -e  env-Datei mit den Zugangsdaten (Standard: src/.env, nicht versioniert)
#   -v  sqlcmd-Variable (wird als -v NAME=WERT übergeben, steht also in der Befehlszeile: keine Geheimnisse)
#   -p  geheime sqlcmd-Variable: Wert aus der lokalen Variable QUELLE (Standard NAME, auch aus der env-Datei);
#       wird über die Standardeingabe übertragen und im Container als Umgebungsvariable NAME gesetzt, die sqlcmd
#       für $(NAME) einsetzt. Nie in einer Befehlszeile.
#
# env-Datei: SQL_PASSWORD, SQL_USER, SQL_DATABASE, SQL_PORT; optional SQL_HOST (Standard 127.0.0.1, vom
# Docker-Host aus gesehen), LABSQL_SSH_HOST, LABSQL_IMAGE.
#
# Hinweise:
#   - sqlcmd läuft mit -I (QUOTED_IDENTIFIER ON; nötig für Ledger-Tabellen, gefilterte Indizes und berechnete
#     Spalten), -b (Abbruch mit Exitcode bei Fehler), -C (Serverzertifikat vertrauen, Testumgebung),
#     -W -s "|" (kompakte, durch | getrennte Ausgabe für verify-smoke-test.ps1 -InputPath).
#   - "sqlcmd -i /dev/stdin" liest im Container nichts. Das Skript wird deshalb zuerst in eine Datei im Container
#     geschrieben und dann mit -i gelesen.
#   - Das SQL-Passwort geht als erste Zeile über die Standardeingabe, nie über die Befehlszeile.
set -euo pipefail

fehler() { printf '[labsql] FEHLER: %s\n' "$*" >&2; exit 2; }

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
env_file="$script_dir/../../../.env"
ssh_host=""
vars=()
secrets=()

while getopts ":H:e:v:p:" opt; do
    case "$opt" in
        H) ssh_host="$OPTARG" ;;
        e) env_file="$OPTARG" ;;
        v) [[ "$OPTARG" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || fehler "Ungültige Variable '$OPTARG' (erwartet NAME=WERT)."
           vars+=("$OPTARG") ;;
        p) [[ "$OPTARG" =~ ^[A-Za-z_][A-Za-z0-9_]*(=[A-Za-z_][A-Za-z0-9_]*)?$ ]] || fehler "Ungültige geheime Variable '$OPTARG' (erwartet NAME oder NAME=QUELLE)."
           secrets+=("$OPTARG") ;;
        :) fehler "Option -$OPTARG braucht einen Wert." ;;
        *) fehler "Unbekannte Option -$OPTARG." ;;
    esac
done
shift $((OPTIND - 1))
[[ $# -eq 1 ]] || fehler "Aufruf: labsql.sh [-H ssh-host] [-e env-datei] [-v NAME=WERT]... [-p NAME[=QUELLE]]... <sql-datei>"
sql_file="$1"
[[ -f "$sql_file" ]] || fehler "SQL-Datei '$sql_file' nicht gefunden."
[[ -f "$env_file" ]] || fehler "env-Datei '$env_file' nicht gefunden."

cli_ssh_host="$ssh_host"
set -a
# shellcheck disable=SC1090
source "$env_file"
set +a
ssh_host="${cli_ssh_host:-${LABSQL_SSH_HOST:-}}"
[[ -n "$ssh_host" ]] || fehler "Kein SSH-Host: -H angeben oder LABSQL_SSH_HOST setzen."
for v in SQL_PASSWORD SQL_USER SQL_DATABASE SQL_PORT; do
    [[ -n "${!v:-}" ]] || fehler "$v fehlt in '$env_file'."
done
[[ "$SQL_PASSWORD" != *$'\n'* ]] || fehler "SQL_PASSWORD darf keinen Zeilenumbruch enthalten."

sql_host="${SQL_HOST:-127.0.0.1}"
image="${LABSQL_IMAGE:-mcr.microsoft.com/mssql/server:2022-latest}"

# Geheime Variablen: Werte prüfen, Namen für die entfernte Seite sammeln
secret_names=()
secret_values=()
for s in "${secrets[@]+"${secrets[@]}"}"; do
    name="${s%%=*}"
    source_var="${s#*=}"
    value="${!source_var:-}"
    [[ -n "$value" ]] || fehler "Quellvariable $source_var für $name ist leer oder fehlt."
    [[ "$value" != *$'\n'* ]] || fehler "Wert von $source_var darf keinen Zeilenumbruch enthalten."
    secret_names+=("$name")
    secret_values+=("$value")
done

# Im Container: Skript aus der Standardeingabe in eine Datei schreiben, dann sqlcmd mit -i
inner='f=$(mktemp /tmp/labsql.XXXXXX.sql) && cat > "$f" && exec /opt/mssql-tools18/bin/sqlcmd "$@" -i "$f"'
sqlcmd_args=(-C -b -I -W -s '|' -S "$sql_host,$SQL_PORT" -U "$SQL_USER" -d "$SQL_DATABASE")
for v in "${vars[@]+"${vars[@]}"}"; do sqlcmd_args+=(-v "$v"); done

remote='read -r P && export SQLCMDPASSWORD="$P" && unset P'
env_args=(-e SQLCMDPASSWORD)
for name in "${secret_names[@]+"${secret_names[@]}"}"; do
    remote+=" && read -r $name && export $name"
    env_args+=(-e "$name")
done
remote+=" && $(printf '%q ' docker run --rm -i --network host "${env_args[@]}" --entrypoint /bin/bash "$image" -c "$inner" labsql "${sqlcmd_args[@]}")"

{
    printf '%s\n' "$SQL_PASSWORD"
    for value in "${secret_values[@]+"${secret_values[@]}"}"; do printf '%s\n' "$value"; done
    cat "$sql_file"
} | ssh "$ssh_host" "$remote"
