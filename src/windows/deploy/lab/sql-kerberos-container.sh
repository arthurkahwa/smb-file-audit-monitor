#!/usr/bin/env bash
# Nur Testumgebung: richtet im SQL-Server-Container (Linux) die AD-Anmeldung (Kerberos) und ein TLS-Zertifikat ein,
# damit die Testumgebung dieselbe Anmeldung wie Produktion nutzt (gMSA + Integrated Security, kein SQL-Passwort).
# In Produktion (SQL Server unter Windows, Domänenmitglied) entfällt dieser Schritt.
#
# Läuft auf dem Docker-Host. Idempotent: kopiert Dateien nur bei Abweichung und startet den Container nur neu, wenn
# sich etwas geändert hat (Ausgabe „keine Änderung“ sonst).
#
# Aufruf:
#   sql-kerberos-container.sh -c <container> -r <REALM> -k <kdc-host> -a <sAMAccountName> \
#       -t <keytab-datei> [-C <zertifikat.pem> -K <schlüssel.pem>]
#
#   -c  Containername (z. B. mssql)
#   -r  Kerberos-Realm (DNS-Domäne in Großbuchstaben)
#   -k  KDC/Domänencontroller (DNS-Name); der Container muss ihn auflösen können
#   -a  AD-Dienstkonto des SQL Servers (network.privilegedadaccount)
#   -t  Keytab aus lab/sql-kerberos.ps1 (Geheimnis; nach dem Lauf löschen)
#   -C/-K  optional: TLS-Zertifikat und privater Schlüssel (PEM) für network.tlscert/tlskey
#
# Dateien im Container (alle unter /var/opt/mssql, also im Daten-Volume, außer /etc/krb5.conf):
#   /var/opt/mssql/secrets/mssql.keytab, /var/opt/mssql/secrets/tls.{pem,key}, /var/opt/mssql/krb5.conf
#   /etc/krb5.conf liegt in der beschreibbaren Schicht des Containers. Wird der Container neu erzeugt (docker rm/run),
#   muss das Skript erneut laufen (oder /etc/krb5.conf als Volume einbinden). Ohne /etc/krb5.conf scheitern
#   AD-Anmeldungen, SQL-Logins funktionieren weiter.
set -euo pipefail

fehler() { printf '[sql-kerberos] FEHLER: %s\n' "$*" >&2; exit 2; }
info() { printf '[sql-kerberos] %s\n' "$*"; }

container="" realm="" kdc="" account="" keytab="" cert="" key=""
while getopts ":c:r:k:a:t:C:K:" opt; do
    case "$opt" in
        c) container="$OPTARG" ;; r) realm="$OPTARG" ;; k) kdc="$OPTARG" ;; a) account="$OPTARG" ;;
        t) keytab="$OPTARG" ;; C) cert="$OPTARG" ;; K) key="$OPTARG" ;;
        *) fehler "Unbekannte Option oder fehlender Wert." ;;
    esac
done
for v in container realm kdc account keytab; do [[ -n "${!v}" ]] || fehler "Parameter für $v fehlt."; done
[[ -f "$keytab" ]] || fehler "Keytab '$keytab' nicht gefunden."
[[ -z "$cert" || -f "$cert" ]] || fehler "Zertifikat '$cert' nicht gefunden."
[[ -z "$key" || -f "$key" ]] || fehler "Schlüssel '$key' nicht gefunden."
[[ ( -z "$cert" && -z "$key" ) || ( -n "$cert" && -n "$key" ) ]] || fehler "-C und -K nur gemeinsam."
[[ "$realm" =~ ^[A-Z0-9.-]+$ ]] || fehler "Realm muss in Großbuchstaben angegeben werden."
domain="$(printf '%s' "$realm" | tr '[:upper:]' '[:lower:]')"

changed=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/krb5.conf" <<EOF
[libdefaults]
    default_realm = $realm
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false

[realms]
    $realm = {
        kdc = $kdc
        admin_server = $kdc
    }

[domain_realm]
    .$domain = $realm
    $domain = $realm
EOF

# Kopiert eine Datei in den Container, wenn sie abweicht; setzt Besitzer mssql und Modus
put() {
    local src="$1" dst="$2" mode="$3"
    local want have
    want="$(sha256sum < "$src" | cut -d' ' -f1)"
    have="$(docker exec -u 0 "$container" sh -c "[ -f '$dst' ] && sha256sum < '$dst' | cut -d' ' -f1" || true)"
    if [[ "$want" != "$have" ]]; then
        docker exec -u 0 "$container" mkdir -p "$(dirname "$dst")"
        docker cp "$src" "$container:$dst"
        info "aktualisiert: $dst"
        changed=1
    fi
    docker exec -u 0 "$container" sh -c "chown mssql:mssql '$dst' 2>/dev/null || chown 10001:10001 '$dst'; chmod $mode '$dst'"
}

put "$tmp/krb5.conf" /etc/krb5.conf 644
put "$tmp/krb5.conf" /var/opt/mssql/krb5.conf 644
put "$keytab" /var/opt/mssql/secrets/mssql.keytab 400
if [[ -n "$cert" ]]; then
    put "$cert" /var/opt/mssql/secrets/tls.pem 400
    put "$key" /var/opt/mssql/secrets/tls.key 400
fi

# mssql-conf-Einstellungen (nur bei Abweichung)
setting() {
    local name="$1" value="$2" section="${1%%.*}" k="${1#*.}" current
    current="$(docker exec -u 0 "$container" sh -c "awk -v s='[$section]' -v k='$k' '
        \$0==s {f=1; next} /^\[/ {f=0} f && \$1==k {sub(/^[^=]*= */, \"\"); print; exit}' /var/opt/mssql/mssql.conf 2>/dev/null" || true)"
    if [[ "$current" != "$value" ]]; then
        docker exec -u 0 "$container" /opt/mssql/bin/mssql-conf set "$name" "$value" >/dev/null
        info "mssql-conf: $name = $value"
        changed=1
    fi
}
setting network.kerberoskeytabfile /var/opt/mssql/secrets/mssql.keytab
setting network.privilegedadaccount "$account"
setting network.enablekdcfromkrb5conf true
setting network.disablesssd true
if [[ -n "$cert" ]]; then
    setting network.tlscert /var/opt/mssql/secrets/tls.pem
    setting network.tlskey /var/opt/mssql/secrets/tls.key
    setting network.tlsprotocols 1.2
fi
docker exec -u 0 "$container" sh -c "chown mssql:mssql /var/opt/mssql/mssql.conf 2>/dev/null || chown 10001:10001 /var/opt/mssql/mssql.conf"

if [[ "$changed" -eq 1 ]]; then
    info "Container $container wird neu gestartet."
    docker restart "$container" >/dev/null
    for _ in $(seq 1 60); do
        if docker logs --since 2m "$container" 2>&1 | grep -q 'SQL Server is now ready for client connections'; then
            info "SQL Server ist bereit."
            exit 0
        fi
        sleep 2
    done
    fehler "SQL Server meldet nach 120 s keine Bereitschaft; docker logs $container prüfen."
else
    info "keine Änderung"
fi
