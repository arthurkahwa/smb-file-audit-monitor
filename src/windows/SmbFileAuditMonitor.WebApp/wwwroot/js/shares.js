// shares.js – Freigabenübersicht (Issue #27): Coverage, Audit-Konfigurationsstatus (rot bei AuditingNotConfigured/Unresolved).
(function () {
  'use strict';

  var F = window.Fleet;
  var tbody = document.getElementById('rows');
  if (!tbody || !F) return;

  // Feste Zuordnung Zustand -> Farbklasse und Text; unbekannte Zustände fallen auf neutral
  var STATE = {
    Ok: { cls: 'b-Create', text: 'In Ordnung' },
    NotChecked: { cls: 'b-Medium', text: 'Nicht geprüft' },
    Disabled: { cls: 'b-neutral', text: 'Deaktiviert' },
    Unresolved: { cls: 'b-Critical', text: 'Nicht aufgelöst' },
    Unreachable: { cls: 'b-Critical', text: 'Nicht erreichbar' },
    AuditingNotConfigured: { cls: 'b-Critical', text: 'Überwachung nicht konfiguriert' },
    FileShareAuditPolicyMissing: { cls: 'b-Medium', text: 'File-Share-Policy fehlt' }
  };
  var ROW = { Critical: 'row-critical', Warning: 'row-warning' };
  var admin = F.isAdmin('sharesPanel');

  function row(s) {
    var tr = F.el('tr', ROW[s.audit.severity] || '');
    var st = STATE[s.audit.state] || { cls: 'b-neutral', text: 'Unbekannt' };
    var c1 = F.el('td'); c1.appendChild(F.badge(st.cls, st.text));
    tr.appendChild(c1);
    tr.appendChild(F.el('td', null, s.serverName));
    tr.appendChild(F.el('td', null, s.displayName));
    tr.appendChild(F.el('td', 'c-sub', s.uncPath));
    tr.appendChild(F.el('td', 'c-sub', F.time(s.coverageOn)));
    tr.appendChild(F.el('td', 'c-sub', F.time(s.lastEventOn)));
    tr.appendChild(F.el('td', 'c-sub', F.time(s.audit.checkedOn)));
    var act = F.el('td');
    if (admin) {
      var btn = F.el('button', 'ctrl', s.isEnabled ? 'Deaktivieren' : 'Aktivieren');
      btn.type = 'button';
      btn.addEventListener('click', function () {
        btn.disabled = true;
        F.sendJson('/api/shares/' + encodeURIComponent(s.id), { isEnabled: !s.isEnabled })
          .then(load).catch(function () { F.setError('Änderung fehlgeschlagen.'); btn.disabled = false; });
      });
      act.appendChild(btn);
    }
    tr.appendChild(act);
    return tr;
  }

  function load() {
    F.setError('');
    return Promise.all([F.getJson('/api/servers'), F.getJson('/api/shares')]).then(function (r) {
      var shares = r[1];
      tbody.textContent = '';
      shares.forEach(function (s) { tbody.appendChild(row(s)); });
      document.getElementById('emptyState').hidden = shares.length > 0;
      F.renderBanner(r[0], shares);
    }).catch(function () { F.setError('Freigaben konnten nicht geladen werden.'); });
  }

  document.getElementById('refreshBtn').addEventListener('click', load);
  load();
  F.every(30000, load);
})();
