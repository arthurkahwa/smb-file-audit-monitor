// fleet-common.js – gemeinsame Helfer für Server- und Freigabenseite (Issue #27).
// Sicherheit: Daten werden ausschließlich über textContent mit Whitelist-Klassen geschrieben, nie als HTML.
(function () {
  'use strict';

  var fmt = new Intl.DateTimeFormat('de-DE', { dateStyle: 'short', timeStyle: 'medium' });

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function badge(cls, text) {
    var b = el('span', 'badge ' + cls);
    b.appendChild(el('span', 'bd'));
    b.appendChild(document.createTextNode(text));
    return b;
  }

  function time(iso) {
    if (!iso) return '–';
    var d = new Date(iso);
    return isNaN(d.getTime()) ? '–' : fmt.format(d);
  }

  function getJson(url) {
    return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) {
      if (!r.ok) throw new Error('http ' + r.status);
      return r.json();
    });
  }

  function sendJson(url, body) {
    return fetch(url, {
      method: 'PUT', credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (r) {
      if (!r.ok) throw new Error('http ' + r.status);
      return r.json();
    });
  }

  function setError(msg) {
    var box = document.getElementById('errorBox');
    box.textContent = msg || '';
    box.hidden = !msg;
  }

  // Rote Gesamtwarnung: offline gemeldete Watcher und Freigaben mit kritischem Audit-Zustand
  function renderBanner(servers, shares) {
    var box = document.getElementById('alertBanner');
    var lines = [];
    servers.forEach(function (s) {
      if (s.status === 'Offline') lines.push('Watcher offline: ' + s.displayName);
    });
    shares.forEach(function (s) {
      if (s.isEnabled && s.audit.severity === 'Critical') {
        lines.push((s.audit.state === 'Unresolved' ? 'Freigabe nicht aufgelöst: ' : 'Überwachung nicht konfiguriert: ') +
          s.serverName + ' / ' + s.displayName);
      }
    });
    box.textContent = '';
    box.hidden = lines.length === 0;
    if (lines.length === 0) return;
    box.appendChild(el('div', null, lines.length === 1 ? '1 kritische Warnung' : lines.length + ' kritische Warnungen'));
    var ul = el('ul');
    lines.forEach(function (l) { ul.appendChild(el('li', null, l)); });
    box.appendChild(ul);
  }

  function isAdmin(panelId) {
    var p = document.getElementById(panelId);
    return !!p && p.getAttribute('data-admin') === 'true';
  }

  function every(ms, fn) {
    document.addEventListener('visibilitychange', function () { if (!document.hidden) fn(); });
    return setInterval(function () { if (!document.hidden) fn(); }, ms);
  }

  window.Fleet = { el: el, badge: badge, time: time, getJson: getJson, sendJson: sendJson, setError: setError,
    renderBanner: renderBanner, isAdmin: isAdmin, every: every };
})();
