# ENVIRONMENT.md — verified facts for implementation

> **For Claude Code.** This document is **ground truth**, and it overrides any assumption or placeholder in `SMB_FILE_AUDIT_MONITOR_SPEC.md`. Where the spec guesses and this document states, **this document wins**.
>
> Fill it in from the outputs of the scripts in this folder. **Do not begin implementation until every 🔴 BLOCKER row is resolved** — each one, if wrong, fails at go-live rather than at build time.
>
> Status legend: ✅ confirmed · ⚠️ needs action before go-live · 🔴 blocker · ❓ not yet collected

---

## 1. Blockers — resolve before writing code

| # | Question | Answer | Status | Source |
|---|---|---|---|---|
| B1 | Does the **production** SQL edition support Ledger? | lab (util02): Developer Edition, `LEDGER_SUPPORTED: YES`; prod: `<Edition>` | ✅ lab · ❓ prod | `sql-prod.txt` |
| B2 | Is `APPEND_ONLY` enforced (DELETE rejected)? | lab: YES (Msg 37359, auch auf `dbo.FileAuditEvents` in FileAuditDb); prod: `<YES/NO>` | ✅ lab · ❓ prod | `sql-prod.txt` |
| B3 | Is the WORM digest share genuinely immutable? | lab: `\\util01\sfam-digests` **WORM_CONFIRMED** (2026-10-19, `collect-worm.ps1` als `svc-sfam-web`: Schreiben ok, Ändern und Löschen blockiert; NTFS write-once + OWNER RIGHTS nur lesen); prod: `<WORM_CONFIRMED / NOT_WORM>` | ✅ lab · ❓ prod | `worm-prod.json` |
| B4 | Is the WORM share administered by a **different team** than the SQL/docker host? | **No — same 2 administrators control both, in both domains.** | ✅ resolved: **accepted risk**, see §7 D9 and spec Component 10.11 | **manual (client-provided)** |
| B5 | Is "Audit File System" enabled on every file server? | lab: UTIL01 ✅ (File System Erfolg+Fehler, Handle Manipulation Erfolg; seit 2026-10-19); prod: `<list>` | ❓ prod | `fs-*.json` |
| B6 | Do all monitored shares have SACLs with OI/CI inheritance? | lab: UTIL01 `folderwatcher` ✅ (Everyone, Erfolg, OI/CI); prod: `<list>` | ❓ prod | `fs-*.json` |

**If B1 or B2 is NO** — the tamper-evidence design does not work as specified. Stop and escalate; do not substitute a non-ledger table silently.
**If B3 is NO** — stop; the WORM target is not doing its job and needs a different storage mechanism.
**B4 is NO in this deployment, and that has been explicitly accepted** (§7 D9). Consequence, stated precisely: the ledger and audit trail remain tamper-evident against the application, service accounts, external attackers, and accidental change — but **not** against the two administrators named in §7, who could tamper and regenerate a matching digest. This is a documented, proportionate acceptance for a two-person admin team, not an unresolved gap. Do not re-derive "separate custody" anywhere in the implementation; it does not exist here.
**If B5 or B6 is NO** — the watcher will run, report healthy, and record `NoSubject` for every event. It looks like it works. Fix before trusting any output.

---

## 2. Active Directory

| | Development | Production |
|---|---|---|
| DNS domain | `lab.local` | `ap-architekten.local` |
| **NetBIOS name** | `LAB` ✅ | `<from ad-prod.json>` ← **do not assume `AP-ARCHITEKTEN`** |
| Domain controllers | `util01.lab.local` (192.168.2.71, Windows Server 2016, einziger DC, PDC-Emulator) | `<list>` |
| Domain / forest mode | Windows2016 / Windows2016 (Level 7) | `<>` |
| LDAPS (636) reachable | yes ✅ (389, 3268, 3269, 88 ebenfalls offen) | `<yes/no>` |
| LDAPS certificate valid until | 2027-10-19 ✅ (CN=util01.lab.local, neue Enterprise-Root-CA `lab-UTIL01-CA` auf util01, Vorlage DomainController; alte CA `lab-DC01-CA` auf dc01 nicht mehr erreichbar) | `<date>` |
| `FileAuditAdmins` exists | yes ✅ (angelegt 2026-10-19, 0 Mitglieder) | `<yes/no>` (`<n>` members) |
| `SecurityAuditors` exists | yes ✅ (angelegt 2026-10-19, 0 Mitglieder) | `<yes/no>` (`<n>` members) |
| Watcher service account | gMSA `sfam-w-util01$` ✅ (je Dateiserver eigenes gMSA, nur UTIL01 abrufberechtigt; seit 2026-12-03, #37). Altes Konto `svc-sfam-watcher` ungenutzt | gMSA je Dateiserver |
| Web app service account | gMSA `sfam-web$` ✅ (App-Pool, SPN `HTTP/auditapp.lab.local`). Altes Konto `svc-sfam-web` ungenutzt | gMSA |

Erhoben 2026-10-19 per LDAPS vom Mac (`Administrator@lab.local`). ✅ **Uhrzeit:** util01 ging ~99 min vor; am 2026-10-19 per `Set-Date` korrigiert und auf NTP `de.pool.ntp.org` umgestellt — Abweichung danach ~1 ms.

**Implementation notes for Claude Code:**
- Group names are configured **without a domain prefix** and resolved against the current domain at runtime. Never emit `LAB\FileAuditAdmins` into config or code.
- Bind by **domain name**, never a DC hostname. `ldap://dc01...` is a defect.
- If LDAPS is not reachable, the macOS dev auth path is **not usable** — a simple bind over 389 sends the password in cleartext from an unjoined host.

---

## 3. SQL Server

| | Development | Production |
|---|---|---|
| Host | Docker container on Ubuntu | Native Windows Server |
| `HostPlatform` | `Linux` | `Windows` |
| Server / port | `util02.lab.local,1433` (192.168.2.70; Container `mssql`, Hostname `953fec2bad22`) | `<host>,1433` |
| Authentication | **Integrated Security (Kerberos)** ✅ seit 2026-12-03: AD-Konto `svc-sql-util02`, SPNs `MSSQLSvc/util02.lab.local[:1433]`, Keytab im Volume, Container mit `--dns 192.168.2.71,192.168.2.1` und `--add-host` für `util01.lab.local`, `lab.local`, `LAB` neu erzeugt (`src/windows/deploy/lab/`). TLS-Zertifikat `CN=util02.lab.local` von `lab-UTIL01-CA` (bis 2028-12), `TrustServerCertificate=False`. sysadmin per Windows-Login: `LAB\Domain Admins`, `LAB\UTIL01$` (Automatisierung). SQL-Logins `sfam_*` nur noch für Mac/Altbestand | Integrated Security |
| Product version | `16.0.4255.1` (CU25) | `<16.x.x>` |
| **Edition** | Developer Edition (64-bit) | `<Edition>` |
| **Editions match?** | `<yes/no>` | ⚠️ if no — Developer has Enterprise features; you can build what won't deploy |
| **Collation** | DB `FileAuditDb`: `Latin1_General_CI_AS` (Server: `SQL_Latin1_General_CP1_CI_AS`) | `<>` |
| **Collations match?** | `<yes/no>` | 🔴 if no — `EventKey` dedup diverges between environments |
| Snapshot isolation | ON (FileAuditDb) | `<ON/OFF>` (required for ledger verification) |
| Auth mode | vorerst `sa` (Logins `sfam_dev`/`sfam_webapp` noch nicht angelegt) | Integrated Security |
| TLS | `TrustServerCertificate=true` (lab only) | real certificate required |
| `FileAuditDb` already exists | `<yes/no>` | `<yes/no>` |
| Audit directory | `<path>` | `<path>` |

**Implementation notes:**
- `init-database.sql` self-adapts via `SERVERPROPERTY('HostPlatform')`. **Run the same script unmodified on both.** Editing it per environment reintroduces the drift the design exists to prevent.
- Auth differs **only inside the connection string**. `Microsoft.Data.SqlClient` handles both with zero code difference — no `#if`, no branch.
- Automatic ledger digest upload is **Azure-only** and therefore unavailable in both environments. The web app generates and stores digests. Do not attempt `LEDGER_DIGEST_STORAGE_ENDPOINT`.

---

## 4. Docker host (development SQL)

| Item | Value | Status |
|---|---|---|
| Ubuntu version / arch | `<>` | |
| Docker version | `<>` | |
| Image tag | `<>` | ⚠️ must be pinned, never `:latest` |
| `/var/opt/mssql` on a named volume | `<yes/no>` | 🔴 if no — `docker rm` destroys the audit trail |
| Audit dir on a mounted volume | `<yes/no>` | 🔴 if no |
| `MSSQL_PID` | `<>` | must match production edition |
| `MSSQL_COLLATION` | `<>` | must match production collation |
| Privileged / read-only rootfs | `<false/…>` | |
| **`docker` group members** | `<list>` | ⚠️ effectively root over the DB files — treat as DBA-equivalent: named, reviewed, logged |

### 4a. CI (GitLab-Runner auf util02)

Eingerichtet für Issue #11; Pipeline-Definition in `.gitlab-ci.yml` (Stages `build` → `test` → `integration`).

| Punkt | Wert |
|---|---|
| Runner | Projekt-Runner `util02-docker` (nur Projekt 41, `locked`), Tags `util02`, `docker`, keine ungetaggten Jobs |
| Betrieb | Container `gitlab-runner` (Image `gitlab/gitlab-runner:v19.4.0`, `--restart always`), ohne root/sudo über die `docker`-Gruppe gestartet |
| Konfiguration | Named Volume `gitlab-runner-config` → `/etc/gitlab-runner` (`config.toml` enthält das Runner-Token, nicht ins Repo) |
| Executor | Docker, Standard-Image `mcr.microsoft.com/dotnet/sdk:10.0`, `pull_policy = if-not-present`, `concurrent = 1` |
| TLS | `/etc/gitlab-runner/certs/util02.lab.local.crt` = Serverzertifikat + „Lab Internal CA“ (aus `~/lab-ca/lab-ca.crt`), per `tls-ca-file` eingebunden |
| Image-Whitelist | `allowed_images`: `mcr.microsoft.com/dotnet/sdk:*`, `mcr.microsoft.com/mssql/server:2022-*`, `testcontainers/ryuk:*`; `allowed_pull_policies`: `if-not-present`, `always` (gilt nur für `image:`/`services:` der Jobs, nicht für Images, die Testcontainers über den Socket startet) |
| Namensauflösung | Lab-DNS kennt `util02.lab.local` nicht → `extra_hosts`: `util02.lab.local` und `gitlab.lab.local` → `192.168.2.70` |
| Testcontainers | Job-Container mounten `/var/run/docker.sock`; SQL-Container laufen direkt auf util02. Die Host-Firewall sperrt Container→Host auf gemappte Ports, daher `SQL_CONTAINER_DIRECT_IP=true` (Verbindung über die Bridge-IP, Port 1433) und `TESTCONTAINERS_RYUK_DISABLED=true`; `after_script` entfernt Container mit Label `folderwatcher.ci-job=<Job-Id>` |
| Projekt-Einstellungen | „Pipelines must succeed“ aktiv; Fork-Pipelines im Elternprojekt aus; Workflow-Regel verwirft MR-Pipelines aus Forks; Sichtbarkeit `private` |

⚠️ **Restrisiko:** Ein Runner mit Docker-Socket ist root-äquivalent auf util02 — und util02 betreibt auch GitLab und den Entwicklungs-SQL-Server. Jeder, der auf einen beliebigen Branch pushen darf, kann über `.gitlab-ci.yml` beliebige Container mit Host-Mounts starten. Deshalb: Projekt-Runner nur für Projekt 41, gesperrt (`locked`), nur getaggte Jobs, keine Fork-Pipelines. Push-Rechte (Developer+) nur an vertrauenswürdige Maintainer vergeben; derzeit einziges Mitglied mit Developer+ ist `arthur` (Owner). Die Image-Whitelist ist kein Schutz gegen Missbrauch des Sockets.

---

## 5. File servers

Repeat per server.

### `UTIL01` (`lab.local`)

Erhoben 2026-10-19 mit `collect-fileserver.ps1` per SSH (Ausgabe: `C:\ProgramData\sfam-envcollect\fs-util01.json` auf UTIL01). UTIL01 ist zugleich der einzige DC.

| Item | Value | Status |
|---|---|---|
| OS / .NET runtime | Windows Server 2016 Standard (10.0.14393) / .NET 8.0.7 + ASP.NET Core 8.0.7 | ✅ |
| Domain | `lab.local` | ✅ |
| Audit File System = Success | ja (Erfolg+Fehler; Handle Manipulation Erfolg; `SCENoApplyLegacyAuditPolicy=1`); Test: 4663/4660 mit Benutzer und Pfad erfasst | ✅ |
| Security log size | 512 MB | ✅ |
| Security log mode | Circular (überschreiben) | ✅ |
| Scrub interval | **10 minutes** | fixed |
| `Event Log Readers` members | `svc-sfam-watcher` | ✅ |
| Long paths enabled | 1 | ✅ |
| Time source / skew | `de.pool.ntp.org`, Stratum 3, Abweichung ~1 ms | ✅ |
| Audit File Share = Success (currently) | nein | ✅ erwartet |
| 5140/5145 events already present | nein | ✅ |
| Shares | **`\\UTIL01\folderwatcher` → `C:\Shares\folderwatcher`** (Freigabe: Domain Admins Voll, Domain Users Ändern; NTFS: Domain Users Ändern), SACL Everyone/Erfolg/OI+CI auf Schreib-, Lösch-, Rechte- und Besitzänderungen (keine Lesezugriffe). Alt: `\\UTIL01\share` → `C:\Temp\share` ohne SACL, nicht überwacht | ✅ |
| Erreichbarkeit SQL | `util02.lab.local:1433` ✅ — Ursache war DNS: A-Record `util02 → 192.168.2.70` fehlte in lab.local (angelegt inkl. PTR), und UTIL01 fragte zuerst den nicht antwortenden `192.168.2.69` (dc01); DNS-Client jetzt `127.0.0.1, 192.168.2.1`. `labsql.lab.local` existiert nicht | ✅ |

#### Lab-Installation mit install-all.ps1 (#37, #22, 2026-12-03)

Frische Installation nach Entfernen der manuellen Installation (Sicherung `C:\Temp\w37\backup-20261203-153051` auf UTIL01), als SYSTEM gestartet, Kit vom Branch `feature/37-installer`:

- Web-App `https://auditapp.lab.local/` (A-Record auf 192.168.2.71, Zertifikat von `lab-UTIL01-CA`, SNI neben der Default Web Site), App-Pool unter `LAB\sfam-web$`; Watcher unter `LAB\sfam-w-util01$`; Datenbank per Kerberos.
- Zweiter und dritter Lauf: „Keine Änderung“, Rauchprüfung bestanden. Deinstallation und Neuinstallation: bestanden.
- Rauchtest `20261203-145259` (als `LAB\Administrator` über `\\UTIL01\folderwatcher`): bestanden, Dateioperationen `Matched`, Ordner `NoSubject` (#57).
- Neustarttest `restart-20261203-145344` (Dienst unmittelbar nach zwei Schreibvorgängen gestoppt, Datei während des Stopps angelegt, gestartet, zwei weitere Dateien): kein Verlust, alle Dateien im Ledger, die während des Stopps angelegte als `Reconciled`. Zusätzlich je ein `Update`/`Reconciled` für die beiden Dateien vor dem Stopp (Duplikate wie bei #63/#64) und ein `Update`/`NoSubject` am Testordner.
- Lab-Hinweis: `SeServiceLogonRight` auf UTIL01 wurde dabei kurzzeitig auf das gMSA reduziert und mit dem Stand vom 2026-12-01 wiederhergestellt (Ursache im Installer behoben).

#### Ende-zu-Ende-Test des Watchers (#22, 2026-12-01)

Build aus `develop` plus damals nicht committeten Änderungen.

- Rauchtest, Lauf `20261201-142234`: bestanden, alle Dateioperationen `Matched`, Ordner-Anlagen `NoSubject` (#57).
- Messung zu #57 (2026-12-02, UTIL01, temporärer Testordner `_sacltest-t1`, danach entfernt; die Freigaben-SACL blieb unverändert):
  - Mit der bestehenden SACL (Write inkl. AppendData/AddSubdirectory, OI/CI) erzeugt `mkdir` über die UNC-Freigabe weder am neuen Ordner noch am Elternordner ein Ereignis (Option B bringt nichts, AddSubdirectory ist bereits abgedeckt).
  - Mit einem zusätzlichen Eintrag Everyone/Erfolg/`ReadData` (ListDirectory), nur ContainerInherit, erzeugt jedes `mkdir` (`Directory.CreateDirectory` und `cmd mkdir`) ein 4656 am neuen Ordner mit Maske `0x100081` und dem Benutzer. Es folgt kein 4663.
  - Folgen von Option C: Jedes Auflisten eines Ordners erzeugt ebenfalls 4656/4663 (`ReadData`). Der Korrelator müsste ein Lese-4656 als Beleg für eine Ordner-Anlage zulassen und ungepaarte Lese-Ereignisse unterdrücken, ohne `EnableReadAuditing` zu brechen. Das ist nicht umgesetzt; Entscheidung weiter offen (#57), Stand bleibt Option A (Ordner-Anlagen `NoSubject`).
- SQL-Ausfall (TCP 1433 ausgehend blockiert) mit Dienstneustart, Lauf `restart-20261201-142442`: kein Verlust, alle 5 Dateien `Matched`.
- Dabei entstanden zusätzliche `Reconciled`-Duplikate (Ids 2944–2947); Fehler ist offen.
- Datei bei gestopptem Dienst angelegt: als `Reconciled` nachgetragen.

Lab-Änderung vom selben Tag: `Domain Users` dürfen sich an `UTIL01` lokal und per RDP anmelden (Default Domain Controllers Policy, `Remote Desktop Users`). Nur für das Lab, nicht für Produktion.

### `<HOSTNAME>` (`<environment>`)

| Item | Value | Status |
|---|---|---|
| OS / .NET runtime | `<>` | .NET 8 required |
| Domain | `<>` | |
| Audit File System = Success | `<yes/no>` | 🔴 if no |
| Security log size | `<n> MB` | ⚠️ if < 512 MB |
| Security log mode | `<>` | must be overwrite-as-needed |
| Scrub interval | **10 minutes** (decided; also triggers on reconciliation catch-up) | fixed, not per-server |
| `Event Log Readers` members | `<list>` | ⚠️ if anyone other than the watcher service account |
| Long paths enabled | `<0/1>` | |
| Time source / skew | `<>` | ⚠️ if > 2s — widens the correlation window |
| Audit File Share = Success (currently) | `<yes/no>` | expected **no** unless this server is already flagged |
| 5140/5145 events already present | `<yes/no, count>` | ⚠️ if yes and unexplained — investigate before deciding whether to flag |
| Recent 4663 rate (1hr, proxy for 5145 volume) | `<n events/hr>` | informs the sizing decision if flagged |
| **`EnableFileShareAuditing` decision for this server** | `<flag: yes/no>` | see candidate signal below; this is the actual decision, recorded here once made |
| Sensitivity-keyword candidate (script suggestion) | `<yes/no, n shares>` | suggestion only — doesn't set anything |

| Share | UNC | Local path | SACL | OI/CI inheritance | Sensitivity match |
|---|---|---|---|---|---|
| `<name>` | `<\\host\share>` | `<D:\...>` | `<yes/no>` | `<yes/no>` | `<yes/no>` |

**Implementation note:** the local path is what the correlation engine matches Security-log events against. A share whose local path could not be resolved must be marked `Unresolved` and surfaced as an error, never silently monitored.

**On the new rows above:** the sensitivity-match and rate-sample fields are *decision inputs*, produced by `collect-fileserver.ps1`, not the decision itself — nothing here toggles `EnableFileShareAuditing` automatically. Record the actual decision in the row provided, and if it's "yes," confirm Phase 1b's `auditpol` command was run (the pre-existing "Audit File Share = Success" row above, re-checked, is the way to confirm) — a decision recorded here with nothing behind it is exactly the drift the app's own verification (`FileShareAuditPolicyOk`) is built to catch once deployed, but this document is filled in *before* that exists, so don't rely on it as your only check at this stage.


---

## 6. macOS workstation

| Item | Value | Status |
|---|---|---|
| macOS / arch | `<>` | |
| .NET SDK | `<>` | 8.0 required |
| Xcode / Swift | `<>` | required for the iPad app |
| Docker + Rosetta enabled | `<yes/no>` | ⚠️ required — `mssql/server` is amd64-only |
| Reaches DC over 636 | `<yes/no>` | required for dev auth |
| Reaches SQL 1433 | `<yes/no>` | |
| Domain-joined | **no** (expected) | Negotiate/SSO unavailable by design |

**Implementation notes:**
- The **Watcher Service cannot run here** — Event Log and SACL APIs are Windows-only. Build and unit-test on the Mac; run it on a Windows host in `lab.local`.
- `Shared`, `ML`, and all engine test projects target `net8.0` and **must build on macOS**. If one doesn't, a Windows API has leaked into shared code — that is a defect, not an inconvenience.
- Component 3b tests must inject synthetic event sequences, never drive the real `FileSystemWatcher` — macOS FSEvents and Windows `ReadDirectoryChangesW` have different coalescing and rename semantics.

---

## 7. Decisions requiring a human answer

| # | Decision | Answer | Decided by / date |
|---|---|---|---|
| D1 | Retention window | **3 years** (BGB §§ 195/199) | |
| D2 | Who may read attribution | `SecurityAuditor` scope only, every lookup logged | |
| D3 | Works council | **None at this firm** — § 87 BetrVG N/A; Art. 13 notice instead | |
| D4 | Digest generation interval | `<30 min default>` — tampering between digests is undetectable; record in DPIA | |
| D5 | WORM share custodian (both environments) | **The environment's own Domain Admins group** — in practice, 2 named individuals total | |
| D6 | SQL host / docker host custodian | **Same 2 individuals** — no separation from D5 | |
| D7 | Are D5 and D6 different? | **No.** `lab.local` and `ap-architekten.local` Domain Admins have no contact with each other (good separation *between* environments), but *within* each environment there is no separation between host and digest custody. | ✅ accepted, not a blocker — see D9 |
| D9 | Privileged-administrator trust boundary | **Accepted**, and transfers automatically to successors. Ledger/audit is tamper-evident against the application, compromised service accounts, external attackers, and accidental modification. It is **not** tamper-evident against the 2 named administrators (or a compromise of their credentials) — they hold combined host + digest custody in each environment. Documented in spec Component 10.11 and must be carried into the DPIA (go-live gate, spec 10.1). | must appear in DPIA before go-live |
| D10 | Future hardening option for D9 | **Not scheduled.** A concrete, costed roadmap (third-party-held credential / external escrow / independent appliance / third hire) is specified in spec **Component 10.11.1** for if resources are allocated later. Revisit only on a trigger condition listed there (headcount change, client/insurer requirement, audit finding) — not on a calendar. | optional; not a go-live gate |
| D11 | Security-log scrub interval | **10 minutes**, plus an immediate trigger on reconciliation catch-up (spec 3b.6/3b.7). Down from a 60-minute default. | |
| D12 | Who can read the Security log on file servers | **`Event Log Readers` scoped to the watcher service account only** — not general IT staff. Verified per-server by `collect-fileserver.ps1` (§ below). Does **not** reduce Domain Admin access, which is inherent to the OS regardless of group membership — that population remains covered only by D9's acceptance. | verify via `fs-*.json` per server |
| D8 | DPIA completed and signed off | `<yes/no>` | go-live gate |

**D9 detail — the two administrators (internal use only; do not copy this line into the public spec or DPIA text verbatim, reference §7 instead):**

| Environment | Name / role | Contact |
|---|---|---|
| `lab.local` | `<name/role>` | `<>` |
| `ap-architekten.local` | `<name/role>` | `<>` |

If this is the same person for both, or if it changes, update this table so it reflects who currently holds the access — the D9 acceptance itself transfers automatically and does not need re-signing when it does.

---

## 8. Known divergences (accepted, with consequences)

| Divergence | Consequence | Mitigation |
|---|---|---|
| Dev SQL on Linux, prod on Windows | Integrated Security, real TLS certs, and the prod audit path are **never exercised in the lab** | Verify on the Windows host before go-live (promotion checklist, spec 0.7) |
| Mac uses SQL auth; prod uses Integrated Security | Only the Mac uses SQL auth; the lab services and installer use Integrated Security (Kerberos) since 2026-12-03 | — |
| Lab uses `TrustServerCertificate=true` | Certificate problems are **invisible** in the lab | Prod must use `false` + a real cert; test explicitly |
| `LocalDev` disables Negotiate | SSO untested on the Mac | Exercised on the Windows lab host |
| No independent digest/audit custodian (D5–D7, D9) | Ledger/audit is not tamper-evident against the 2 administrators who hold combined access | Accepted for this org's size; scope of the guarantee stated precisely in spec 10.11 and the DPIA, not silently assumed |

**`LocalDev` and the Linux lab are not sign-off environments.** Green tests there mean the logic is right and nothing more — they say nothing about SACLs, Event Log correlation, Negotiate, DPAPI, or TLS. Promotion gates on a passing run on a Windows host in `lab.local`.

**The admin trust-boundary row above is not a testing gap** — no amount of testing changes it. The acceptance attaches to the **role** (whoever administers each domain), not the individual: if either administrator is replaced, the acceptance transfers to their successor automatically — nothing needs re-signing. Keep the names table below current as a record of who currently holds the access, not as a re-approval trigger.

---

## 9. Sign-off

| Item | Confirmed by | Date |
|---|---|---|
| All blockers (§1) resolved | | |
| Environment facts verified against script output | | |
| DPIA completed | | |
| Cleared to begin implementation | | |
