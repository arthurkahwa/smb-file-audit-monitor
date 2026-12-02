# Designsystem der Web-App

Quelle der Wahrheit ist `src/windows/SmbFileAuditMonitor.WebApp/wwwroot/css/theme.css` (Spec Component 4b); Seitenstile (`events.css`, `servers.css`, `security.css`, `operations.css`, `settings.css`) ergänzen nur und verwenden ausschließlich Variablen daraus. Die Vorlage `audit-console-themed.html` der Spec ist nicht Teil dieses Repositorys.

## 1. Thema

Dunkel ist Standard (`:root`), Hell wird über `[data-theme="light"]` am `html`-Element gesetzt. Die Wahl liegt unter `localStorage` mit dem Schlüssel `sfam-theme`; ein Bootstrap-Skript im `<head>` von `Pages/Shared/_Layout.cshtml` setzt das Thema vor dem ersten Zeichnen (kein Aufblitzen). Der Umschalter ist in `wwwroot/js/site.js`; ist der Speicher nicht verfügbar, gilt die Wahl nur für die Seite.

## 2. Farbwerte

| Token | Dunkel | Hell |
|---|---|---|
| `--bg` | `#0a0f14` | `#eef2f4` |
| `--surface` | `#0f1820` | `#ffffff` |
| `--surface-2` | `#14202a` | `#f4f8f9` |
| `--elev` | `#172734` | `#ffffff` |
| `--border` | `#21323d` | `#d6dee3` |
| `--border-soft` | `#1a2832` | `#e7eef1` |
| `--text` | `#e2ecf2` | `#16222b` |
| `--muted` | `#8198a6` | `#566671` |
| `--faint` | `#798996` | `#636f76` |
| `--accent` | `#2dd4bf` | `#0f766e` |
| `--accent-ink` | `#06231f` | `#ffffff` |
| `--accent-soft` | `#123734` | `#dcefec` |
| `--err` / `--err-bg` | `#f87171` / `#2a1417` | `#d11a2a` / `#fbeaec` |
| `--warn` / `--warn-bg` | `#f5b94a` / `#2a2010` | `#9b5d09` / `#f8efdd` |
| `--info` / `--info-bg` | `#4cb7e8` / `#0e2533` | `#0b6ea8` / `#e3f0f8` |
| `--debug` / `--debug-bg` | `#8092a0` / `#1a2530` | `#5a6b75` / `#eef2f4` |

Abweichung von der Spec-Tabelle: `--faint` (dunkel und hell) und `--warn` (hell) sind nachgedunkelt bzw. aufgehellt, damit sie 4,5:1 (WCAG 2.1 AA) erreichen. Ein Test (`ThemeCssTests`) prüft die Kontraste.

## 3. Typografie

`--sans` (Systemschrift, `ui-sans-serif, system-ui, …`) für Oberfläche, `--mono` (`ui-monospace, "SF Mono", …`) für Daten und Beschriftungen; Basisgröße 14 px, Zeilenhöhe 1,5. Es werden keine Webfonts geladen.

## 4. Semantik

- Fehler `--err`, Warnung `--warn`, Information `--info`, Debug `--debug`, Erfolg und Markenfarbe `--accent`.
- Risikofarbige Zeilenkante: `tr.row-critical td:first-child` mit `--err`, `tr.row-warning` mit `--warn` (`servers.css`).
- Fokus: 2 px Rahmen in `--accent`; Sprunglink `.skip`; `prefers-reduced-motion` schaltet Animationen ab (Zeilenanimation in `events.css`).

## 5. Bausteine

Kopfleiste (`header.bar`), Navigation (`nav.side`), Marke und Logo, `LIVE`-Anzeige mit pulsierendem Punkt (`.live`, Zustände `open`, `connecting`, `reconnecting`, `closed`), Pille (`.pill.ok`, `.pill.alert`, für den Ledger-Zustand), Schaltflächen (`.ctrl`), Abzeichen (`.badge`), Tabellenzeilen (`tr.row`), Statuskästen (`.sec-status`, `.sec-alert`, `.fleet-alert`), Einstellungsfelder (`.set-input`). Die genauen Regeln stehen in den CSS-Dateien.

## 6. Diagramme und iPad

Die Startseite (`Pages/Index.cshtml`) zeichnet zwei Diagramme (`actionChart`, `riskChart`) mit Chart.js 4, geladen von `cdn.jsdelivr.net` (nicht von cdnjs, wie das Projekt vorsieht). Die iPad-App (SwiftUI, Swift Charts in `MLInsightsView`) hat eigene Farbdefinitionen; ein gemeinsamer Token-Export ist nicht vorhanden, ein Abgleich mit der Tabelle oben erfolgt von Hand.
