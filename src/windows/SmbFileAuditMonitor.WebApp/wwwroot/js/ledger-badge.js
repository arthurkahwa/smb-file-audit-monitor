// ledger-badge.js – Integritäts-Plakette in der Kopfzeile (Issue #28, Spec Component 4): grün = letzte Prüfung bestanden,
// rot (pulsierend) = Manipulation erkannt, neutral = unbekannt. Zustand per REST; die Sicherheitsseite meldet Änderungen
// über das Dokument-Ereignis 'sfam-ledger'. Werte werden ausschließlich per textContent geschrieben.
(function () {
  'use strict';
  var badge = document.getElementById('ledgerBadge');
  if (!badge) return;
  var text = document.getElementById('ledgerBadgeText');

  var LABELS = {
    ok: ['Ledger geprüft', 'Ledger-Integrität: letzte Prüfung bestanden'],
    alert: ['MANIPULATION', 'Ledger-Integrität: Manipulation erkannt'],
    unknown: ['Ledger ungeprüft', 'Ledger-Integrität: noch nicht geprüft']
  };

  function apply(state) {
    if (!LABELS[state]) state = 'unknown';
    badge.setAttribute('data-state', state);
    badge.classList.toggle('ok', state === 'ok');
    badge.classList.toggle('alert', state === 'alert');
    if (text) text.textContent = LABELS[state][0];
    badge.setAttribute('aria-label', LABELS[state][1]);
  }

  function refresh() {
    fetch('/api/ledger/status', { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (s) {
        if (!s) return;
        apply(s.lastResult === 'Passed' ? 'ok' : s.lastResult === 'TamperDetected' ? 'alert' : 'unknown');
      })
      .catch(function () { /* Plakette bleibt neutral */ });
  }

  document.addEventListener('sfam-ledger', function (e) { apply(e.detail && e.detail.state); });
  apply('unknown');
  refresh();
})();
