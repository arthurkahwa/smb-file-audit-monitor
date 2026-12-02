// servers.js – Serverübersicht (Issue #27): Heartbeat-Status, Freigaben, Audit-Warnungen; Admin kann (de)aktivieren.
(function () {
  'use strict';

  var F = window.Fleet;
  var tbody = document.getElementById('rows');
  if (!tbody || !F) return;

  var STATUS = {
    Online: { cls: 'b-Create', text: 'Online' },
    Offline: { cls: 'b-Delete', text: 'Offline' },
    Disabled: { cls: 'b-neutral', text: 'Deaktiviert' }
  };
  var admin = F.isAdmin('serversPanel');

  function row(s) {
    var tr = F.el('tr', s.status === 'Offline' ? 'row-critical' : (s.auditProblemCount > 0 ? 'row-warning' : ''));
    var st = STATUS[s.status] || STATUS.Disabled;
    var c1 = F.el('td'); c1.appendChild(F.badge(st.cls, st.text));
    var c2 = F.el('td'); c2.textContent = s.displayName;
    if (s.machineName !== s.displayName) c2.appendChild(F.el('div', 'c-sub', s.machineName));
    tr.appendChild(c1); tr.appendChild(c2);
    tr.appendChild(F.el('td', 'c-sub', F.time(s.lastHeartbeatOn)));
    tr.appendChild(F.el('td', 'c-sub', s.watcherVersion || '–'));
    tr.appendChild(F.el('td', null, s.shareCount));
    var warn = F.el('td');
    if (s.auditProblemCount > 0) warn.appendChild(F.badge('b-High', s.auditProblemCount + ' offen'));
    else warn.textContent = '0';
    tr.appendChild(warn);
    tr.appendChild(F.el('td', 'c-sub', F.time(s.lastScrubOn)));
    var act = F.el('td');
    if (admin) {
      var btn = F.el('button', 'ctrl', s.status === 'Disabled' ? 'Aktivieren' : 'Deaktivieren');
      btn.type = 'button';
      btn.addEventListener('click', function () {
        btn.disabled = true;
        F.sendJson('/api/servers/' + encodeURIComponent(s.id), { isEnabled: s.status === 'Disabled' })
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
      var servers = r[0];
      tbody.textContent = '';
      servers.forEach(function (s) { tbody.appendChild(row(s)); });
      document.getElementById('emptyState').hidden = servers.length > 0;
      F.renderBanner(servers, r[1]);
    }).catch(function () { F.setError('Server konnten nicht geladen werden.'); });
  }

  document.getElementById('refreshBtn').addEventListener('click', load);
  load();
  F.every(30000, load);
})();
