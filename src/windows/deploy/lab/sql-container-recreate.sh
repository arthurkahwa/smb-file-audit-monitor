#!/usr/bin/env bash
# Nur Testumgebung: erzeugt den SQL-Server-Container mit dauerhafter Namensauflösung für die AD-Domäne neu.
#
# SQL Server unter Linux sucht für Windows-Anmeldungen den Domänencontroller über DNS und löst dabei auch den
# NetBIOS-Domänennamen (z. B. LAB) als Hostnamen auf. Docker erzeugt /etc/hosts und /etc/resolv.conf bei jedem Start
# neu; Einträge dort gehen also verloren. Dieses Skript erzeugt den Container daher mit --dns (DNS-Server der
# Domäne zuerst) und --add-host (Domänenname, NetBIOS-Name, DC) neu und bindet /etc/krb5.conf aus dem Daten-Volume ein.
#
# Übernommen werden: Image (exakt dieselbe Image-ID, kein Update), Umgebungsvariablen (inkl. SA-Passwort; nur über eine
# temporäre Datei mit Modus 600, nie in einer Befehlszeile), Hostname (bleibt @@SERVERNAME), Volumes, Portfreigaben,
# Neustartrichtlinie. Idempotent: hat der Container die gewünschten Einstellungen schon, passiert nichts.
#
# Aufruf: sql-container-recreate.sh -c <container> -d <dns-server[,dns-server]> -n <domäne> -b <NETBIOS> -k <dc-fqdn> -i <dc-ip> [-p <port>]
set -euo pipefail

fehler() { printf '[sql-recreate] FEHLER: %s\n' "$*" >&2; exit 2; }
info() { printf '[sql-recreate] %s\n' "$*"; }

container="" dns="" domain="" netbios="" dc="" dcip="" port=1433
while getopts ":c:d:n:b:k:i:p:" opt; do
    case "$opt" in
        c) container="$OPTARG" ;; d) dns="$OPTARG" ;; n) domain="$OPTARG" ;; b) netbios="$OPTARG" ;;
        k) dc="$OPTARG" ;; i) dcip="$OPTARG" ;; p) port="$OPTARG" ;; *) fehler "Unbekannte Option oder fehlender Wert." ;;
    esac
done
for v in container dns domain netbios dc dcip; do [[ -n "${!v}" ]] || fehler "Parameter für $v fehlt."; done

inspect() { docker inspect --format "$1" "$container"; }
want_hosts="$dc:$dcip $domain:$dcip $netbios:$dcip"
have_hosts="$(inspect '{{range .HostConfig.ExtraHosts}}{{.}} {{end}}' | xargs)"
have_dns="$(inspect '{{range .HostConfig.Dns}}{{.}},{{end}}' | sed 's/,$//')"
have_krb="$(inspect '{{range .Mounts}}{{if eq .Destination "/etc/krb5.conf"}}yes{{end}}{{end}}')"
if [[ "$have_hosts" == "$want_hosts" && "$have_dns" == "$dns" && "$have_krb" == "yes" ]]; then
    info "keine Änderung"
    exit 0
fi

image="$(inspect '{{.Image}}')"
hostname="$(inspect '{{.Config.Hostname}}')"
restart="$(inspect '{{.HostConfig.RestartPolicy.Name}}')"
volume="$(inspect '{{range .Mounts}}{{if eq .Destination "/var/opt/mssql"}}{{.Name}}{{end}}{{end}}')"
[[ -n "$volume" ]] || fehler "Kein benanntes Volume für /var/opt/mssql gefunden; Abbruch (Daten würden verloren gehen)."
volpath="$(docker volume inspect --format '{{.Mountpoint}}' "$volume")"

envfile="$(mktemp)"
chmod 600 "$envfile"
trap 'rm -f "$envfile"' EXIT
inspect '{{range .Config.Env}}{{println .}}{{end}}' | grep -v -E '^(PATH|HOSTNAME)=' | grep -v '^$' > "$envfile"

# krb5.conf aus dem Volume (von sql-kerberos-container.sh angelegt)
docker exec "$container" test -f /var/opt/mssql/krb5.conf || fehler "/var/opt/mssql/krb5.conf fehlt; zuerst sql-kerberos-container.sh ausführen."

info "Container $container wird neu erzeugt (Image $image, Hostname $hostname, Volume $volume)."
docker stop "$container" >/dev/null
docker rename "$container" "$container-alt"
args=(run -d --name "$container" --hostname "$hostname" --restart "${restart:-unless-stopped}" --env-file "$envfile"
      -p "$port:1433" -v "$volume:/var/opt/mssql" -v "$volpath/krb5.conf:/etc/krb5.conf:ro")
IFS=',' read -r -a dnslist <<< "$dns"
for d in "${dnslist[@]}"; do args+=(--dns "$d"); done
for h in $want_hosts; do args+=(--add-host "$h"); done
if ! docker "${args[@]}" "$image" >/dev/null; then
    docker rm "$container" >/dev/null 2>&1 || true
    docker rename "$container-alt" "$container"
    docker start "$container" >/dev/null
    fehler "Neuerzeugung fehlgeschlagen; alter Container wieder gestartet."
fi
for _ in $(seq 1 90); do
    if docker logs "$container" 2>&1 | grep -q 'SQL Server is now ready for client connections'; then
        docker rm "$container-alt" >/dev/null
        info "SQL Server ist bereit; alter Container entfernt."
        exit 0
    fi
    sleep 2
done
fehler "SQL Server meldet nach 180 s keine Bereitschaft; alter Container bleibt als $container-alt erhalten."
