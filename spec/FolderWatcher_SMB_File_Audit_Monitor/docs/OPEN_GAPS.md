# SMB File Audit Monitor — Open Gaps

Status as of 2026-10-17. This is not a restatement of the spec — it's what's
still missing before the system can be built and run for real, despite
`spec/IMPLEMENTATION_COMPLETE.md` describing the package as "ready for
implementation."

## 1. Code — not implemented

Only scaffolding and one example test exist. None of the actual application
code has been written:

- **Correlator / Component 3b** (the correctness core) — no implementation,
  only `tests/CorrelatorTests.cs` as the test-first target
- **WatcherService** — FileSystemWatcher integration, Security Event Log
  reader, SACL verifier, durable spool, event coalescer, dead-letter queue,
  EventLogScrubber — none written
- **WebApp** — API controllers, SignalR hub, Razor Pages (9 pages), auth
  (Negotiate + JWT dual scheme), ML service integration, ledger verification
  service — none written
- **ML models** — anomaly detector, risk classifier, time-series forecast,
  user behavior profiler, sensitive-file classifier — none written
- **iPad app (SwiftUI)** — 8 screens, Swift Charts, offline support — none
  written; no Xcode project exists yet
- **Full test suite** — only the one unit-test file exists; integration
  (Testcontainers), GDPR compliance, E2E (Playwright), accessibility (axe),
  and load (NBomber) tests are all unwritten

What exists and is usable as-is: `database/init-database.sql` (DB DDL),
`config/appsettings.template.json` (config schema),
`spec/PROJECT_STRUCTURE.md` (directory layout + `.csproj` stubs — not
implementation), and `deploy/` (installer tooling).

## 2. Environment — real values still placeholders

The installer (`deploy/install-all.ps1` + manifest) is structurally complete
but every environment-specific value in it is a placeholder until someone
fills in the real infrastructure:

- Actual hostnames: SQL host, IIS/WebApp host, each file server
- Actual monitored share paths per file server
- The domain service account name the IIS app pool will run as — **must be
  created by hand**, and granted SQL `role_webapp` by hand (the installer
  checks for this and reports if it's missing; it does not create it)
- AD CS certificate template name — assumed `"WebServer"` in the script;
  needs confirming against the actual CA, or the cert issued some other way
- SPN registration (`setspn`) for the app pool account — attempted
  best-effort by the installer, but needs someone with the AD rights to
  succeed
- The Hosting Bundle download URL in `deploy/install-webapp.ps1`
  (`https://aka.ms/dotnet/hosting-bundle`) is unverified — confirm it matches
  the .NET version the WebApp targets, or pre-stage the installer locally
  via `-HostingBundleLocalPath`
- `sqlcmd` on macOS (if running the installer from the dev Mac against
  prod's Integrated-Security SQL host) needs a working `kinit`/krb5 setup
  first — untested
- The installer scripts have never been executed against a real Windows
  host (no Windows/pwsh was available where they were written); run against
  lab.local first

## 3. Operational docs — outlines only, not written

Flagged in `spec/BLOCKER_FIXES_SUMMARY.md` as "recommended for go-live," not
fleshed out:

- `docs/privacy-guide.md` — DPIA/ROPA templates
- `docs/operations-guide.md` — runbooks, thresholds, HA procedures
- `docs/deployment-guide.md` — step-by-step walkthrough
- SIEM integration spec — syslog/CEF feed format, which events, config
- Alert rule definitions — thresholds, routing (Slack/Teams/email), dedup
- Disaster recovery playbook — SQL AG failover, restore+verify, spool
  corruption recovery
- Capacity planning — storage/retention math, archival workflow
- Change management matrix — who can do what, how it's logged

## Bottom line

Architecture, DB schema, config schema, and deployment tooling are solid.
The application itself (backend + iPad) is unwritten, several
go-live-blocking docs don't exist, and the installer needs real
infrastructure values plus a few manual AD/DB/cert steps before a run means
anything.
