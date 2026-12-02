# Environment Collection — how to run

These scripts answer the open questions in the spec that **cannot be guessed**. Every one of them, if wrong, surfaces at go-live rather than at build time.

**All scripts are read-only except `collect-worm.ps1`**, which must write a probe file — "is this share genuinely write-once?" is only answerable by trying to modify and delete something and confirming both fail.

---

## What gets answered

| Question | Script | Why it blocks |
|---|---|---|
| Does this SQL edition support **Ledger**? | `collect-sql.sql` | The entire tamper-evidence design depends on it |
| What **collation**? Identical in both? | `collect-sql.sql` | `EventKey` dedup depends on it; a mismatch breaks dedup in one environment only |
| What is the production **NetBIOS** name? | `collect-ad.ps1` | Hyphenated names are often shortened at domain creation |
| Do `FileAuditAdmins` / `SecurityAuditors` exist in **both** forests? | `collect-ad.ps1` | Unprefixed group names must resolve identically in both |
| Is **LDAPS (636)** available? | `collect-ad.ps1`, `collect-mac.sh` | From the unjoined Mac, a bind over 389 sends the password in cleartext |
| Is **"Audit File System"** enabled? Do shares have **SACLs** with OI/CI? | `collect-fileserver.ps1` | Without these the watcher records `NoSubject` for everything — it looks like it works |
| Is the **Security log** big enough? | `collect-fileserver.ps1` | Rollover before the watcher reads = permanently lost attribution |
| What is the **UNC→local** path mapping? | `collect-fileserver.ps1` | The correlation engine needs it to match FSW and Security events |
| Is the **WORM share genuinely immutable**? | `collect-worm.ps1` | If not, the tamper-evidence guarantee is void |
| Is `Event Log Readers` scoped to just the watcher account? | `collect-fileserver.ps1` | Decided: yes-only. A wider group means more people can browse raw usernames in the Security log before it's scrubbed |
| Is `Audit File Share` already on, or 5140/5145 events already present? | `collect-fileserver.ps1` | Detects drift before you've decided anything — an unexplained "yes" means a domain-wide GPO baseline may already be auditing shares you didn't intend to |
| Which shares/servers are candidates for `EnableFileShareAuditing`? | `collect-fileserver.ps1` | Cross-references share names/paths against the sensitivity-keyword list — a suggestion for the decision, not the decision itself |
| Is container data on **named volumes**? Is the image tag **pinned**? | `collect-dockerhost.sh` | `docker rm` otherwise destroys the audit trail |
| Does `MSSQL_PID` **match production's edition**? | `collect-dockerhost.sh` | Developer edition has Enterprise features; building against them fails if prod is Standard |
| Who is in the **`docker` group**? | `collect-dockerhost.sh` | That is effectively root over the database files |
| Is the Mac toolchain + **Rosetta** ready? | `collect-mac.sh` | `mssql/server` is amd64-only; no ARM64 build exists |

---

## Order of execution

Run in this order — later steps depend on earlier answers.

### 1. SQL Server — both instances

```bash
# Development (container on Ubuntu). From the docker host:
docker cp collect-sql.sql <container>:/tmp/
docker exec -i <container> /opt/mssql-tools18/bin/sqlcmd \
    -S localhost -U sa -P '<password>' -C -i /tmp/collect-sql.sql > sql-dev.txt
```

```powershell
# Production (native Windows). From any host with sqlcmd:
sqlcmd -S sql01.ap-architekten.local,1433 -E -i collect-sql.sql -o sql-prod.txt
```

**Stop and read `sql-prod.txt` before continuing.** If `LEDGER_SUPPORTED: NO`, the design does not work as specified and that must be resolved before any code is written.

### 2. Active Directory — once per forest

```powershell
# On a domain-joined machine in lab.local:
.\collect-ad.ps1 -OutFile ad-lab.json

# On a domain-joined machine in ap-architekten.local:
.\collect-ad.ps1 -OutFile ad-prod.json
```

No elevation needed. Reports group member **counts**, not names — member names are personal data, and not scattering identity into ungoverned places is the entire premise of this project. Use `-IncludeMembers` only if you genuinely need the names, and handle the output accordingly.

### 3. File servers — every server that will run a watcher

```powershell
# Run as Administrator on EACH file server:
.\collect-fileserver.ps1 -OutFile fs-<hostname>.json

# Override the sensitivity-keyword list if yours differs from the default
# (must match MlSettings:SensitiveDirectoryKeywords once the app exists):
.\collect-fileserver.ps1 -OutFile fs-FS01.json -SensitivityKeywords "hr","payroll","board"

# Or limit to specific shares:
.\collect-fileserver.ps1 -Shares "Finance","HR" -OutFile fs-FS01.json
```

Must be elevated — `auditpol` and SACL reads need it. Unelevated output is silently incomplete.

### 4. WORM digest store — both environments

```powershell
.\collect-worm.ps1 -SharePath "\\LABWORM\LedgerDigests" -OutFile worm-lab.json
.\collect-worm.ps1 -SharePath "\\WORM01.ap-architekten.local\LedgerDigests" -OutFile worm-prod.json
```

**This writes a probe file.** If the share is genuinely WORM, the probe cannot be deleted and will remain — that is the expected, correct outcome.

### 5. Ubuntu docker host (dev SQL)

```bash
chmod +x collect-dockerhost.sh
./collect-dockerhost.sh > dockerhost-findings.txt 2>&1
# or, if not in the docker group:
sudo ./collect-dockerhost.sh > dockerhost-findings.txt 2>&1
```

### 6. macOS workstation

```bash
chmod +x collect-mac.sh
./collect-mac.sh > mac-findings.txt 2>&1

# override targets if your hostnames differ:
DC_HOST=dc01.lab.local SQL_HOST=labsql.lab.local ./collect-mac.sh > mac-findings.txt 2>&1
```

---

## Collecting the output

Gather every file into one place:

```
findings/
├── sql-dev.txt
├── sql-prod.txt
├── ad-lab.json
├── ad-prod.json
├── fs-FS01.json          (one per file server)
├── fs-FS02.json
├── worm-lab.json
├── worm-prod.json
├── dockerhost-findings.txt
└── mac-findings.txt
```

Then fill in **`ENVIRONMENT.md`** (template alongside these scripts) from those outputs. That single document is what Claude Code reads — the raw outputs are evidence, `ENVIRONMENT.md` is the answer.

---

## Two questions no script can answer

Answer these by hand in `ENVIRONMENT.md`:

1. **Who administers the WORM digest share, and is it the same team that administers the SQL host / docker host?** — **Answered.** Same 2 individuals in each environment; no independent custodian. This is documented as an accepted risk in `ENVIRONMENT.md` §7 (D5–D9) and spec Component 10.11, which state precisely what the ledger remains tamper-evident against (the application, compromised accounts, external attackers, accidental change) and what it does not (these 2 administrators). If admin staffing changes, update the names table in `ENVIRONMENT.md` §7 — the acceptance is scoped to specific people, not a role that renews itself automatically.

2. **What is the production SQL Server licence/edition, and is Ledger included in it?** `collect-sql.sql` tests this empirically on whatever instance you point it at — but confirm the *licensed* production edition matches what you tested, not a Developer-edition stand-in.

---

## Handling the output

The JSON/text files contain infrastructure detail (hostnames, share paths, account names, permissions). Treat them as internal: they map your file-server estate and identify who holds privileged access. Do not paste them into anything public. If you used `-IncludeMembers`, the output contains personal data and falls under the same handling rules as the system itself.
