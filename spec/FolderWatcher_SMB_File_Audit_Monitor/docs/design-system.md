# Design System — SmbFileAuditMonitor

## 1. Console-Aesthetic (Spec Component 4b)

Dark-Default-Konsole mit hellem Toggle. Ein Türkis-Akzent für Chrome; vier Severity-Farben (Rot, Bernstein, Himmelblau, Schiefer) codieren Bedeutung. Monospace für Daten, Sans-Serif für Chrome.

**Theme-Peristenz:** `localStorage` Schlüssel `sfam-theme` (dark/light). No-Flash-Bootstrap im `<head>` von `_Layout.cshtml`.

## 2. Design-Token-Tabelle

### Dark Theme

| Token | Wert | Verwendung |
|---|---|---|
| `--bg-primary` | `#1a1a2e` | Seitenhintergrund |
| `--bg-secondary` | `#16213e` | Panels, Tabellen |
| `--text-primary` | `#e0e0e0` | Fließtext, Werte |
| `--text-secondary` | `#a0a0b0` | Labels, Meta |
| `--accent` | `#00b4d8` | Buttons, Links, LIVE-Indikator |
| `--red` | `#e63946` | Delete, Critical-Risiko |
| `--amber` | `#f4a261` | Rename, Medium-Risiko |
| `--sky` | `#48cae4` | Update |
| `--slate` | `#8d99ae` | Low-Risiko, Info |

### Light Theme

| Token | Wert | Verwendung |
|---|---|---|
| `--bg-primary` | `#f8f9fa` | Seitenhintergrund |
| `--bg-secondary` | `#e9ecef` | Panels, Tabellen |
| `--text-primary` | `#212529` | Fließtext, Werte |
| `--text-secondary` | `#495057` | Labels, Meta |
| `--accent` | `#0077b6` | Buttons, Links |
| `--red` | `#d62828` | Delete, Critical-Risiko |
| `--amber` | `#e76f51` | Rename, Medium-Risiko |
| `--sky` | `#0096c7` | Update |
| `--slate` | `#6c757d` | Low-Risiko, Info |

## 3. Typografie

- **Chrome (UI):** Sans-Serif (SF Pro, system-ui)
- **Daten:** Monospace (JetBrains Mono, Fira Code)
- **Tabular numerals:** Für Zeitstempel, Scores, Counts

## 4. Farben—Semantik (fest, web + iPad geteilt)

### Aktionen

| Aktion | Farbe |
|---|---|
| Create | Türkis (`--accent`) |
| Update | Himmelblau (`--sky`) |
| Delete | Rot (`--red`) |
| Rename | Bernstein (`--amber`) |

### Risikostufen

| Stufe | Farbe |
|---|---|
| Low | Schiefer (`--slate`) |
| Medium | Bernstein (`--amber`) |
| High | Rot (`--red`) |
| Critical | Rot (`--red`), pulsierend |

**Jede Tabellenzeile kodiert ihre Risikostufe über die linke Kantenfarbe.**

## 5. Komponenten

| Komponente | Beschreibung |
|---|---|
| `badge` | Aktion/Risiko-Farbkapsel |
| `stat-card` | KPI-Box (Events heute, Verdächtig, Hohes Risiko, Server online) |
| `log-row` | einzelne Audit-Event-Zeile (linke Kantenfarbe = Risiko) |
| `detail-panel` | Event-Details aufklappen (Pfad, Benutzer, Score) |
| `LIVE-Indikator` | pulsierender Punkt (SignalR-Verbundenheit) |
| `LEDGER-Badge` | „LEDGER OK" / „ALARM" (Verifikationsstatus) |
| `Refresh-Progress` | Fortschrittsbalken für lang laufende Operationen |
| `Sparkline` | Mini-Chart (7-Tage-Verlauf) |

## 6. Referenz-Implementierung

Die visuelle Referenz ist `ui/audit-console-themed.html` — live im Repository unter `SPEC/FolderWatcher_SMB_File_Audit_Monitor/ui/`. Diese HTML-Datei enthält alle Komponenten und Themes zur visuellen Überprüfung.

## 7. Chart.js und iPad SwiftUI

- **Web:** Chart.js (cdnjs CDN). Chart-Serien lesen ihre Farben aus den Theme-Tokennen.
- **iPad:** `import Charts` (Apple native Swift Charts). Gleiche Tokennen-Werte, andere API.

Beide Clients lesenaus denselben Tokennen für cross-Client-Konsistenz.
