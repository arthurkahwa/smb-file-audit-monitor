// events.js – Ereignisprotokoll (Issue #26): REST-Laden, Live-Feed per SignalR und Gap-Replay nach Reconnect.
// Sicherheit: Daten werden ausschließlich über textContent/setAttribute mit Whitelist-Klassen geschrieben, nie als HTML.
(function () {
  'use strict';

  var MAX_ROWS = 500;
  var ACTION_CLASS = { Create: 'b-Create', Update: 'b-Update', Delete: 'b-Delete', Rename: 'b-Rename' };
  var RISK_LEVELS = ['Low', 'Medium', 'High', 'Critical'];

  var $ = function (id) { return document.getElementById(id); };
  var tbody = $('rows');
  if (!tbody) return;

  var rowsById = new Map();   // Id -> tr (Entdoppelung)
  var dataById = new Map();   // Id -> Ereignis
  var lastSeenId = 0;         // höchste gesehene Ledger-Id = Sequenz für Gap-Replay
  var oldestId = 0;
  var nextCursor = null;
  var current = {};           // aktive Filter (Query-Parameter)
  var connection = null;
  var announceTimer = null;
  var pendingAnnounce = 0;
  var anomalyThreshold = null; // wirksamer Schwellwert (Konfiguration bzw. Einstellungsseite, #43)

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

  function setError(msg) {
    var box = $('errorBox');
    box.textContent = msg || '';
    box.hidden = !msg;
  }

  function setLive(state, text) {
    $('liveState').setAttribute('data-state', state);
    $('liveText').textContent = text;
  }

  function riskClass(level) { return RISK_LEVELS.indexOf(level) >= 0 ? level : null; }

  function buildRow(ev) {
    var tr = el('tr', 'row');
    var risk = riskClass(ev.riskLevel);
    if (risk) tr.classList.add('lvl-' + risk); // linke Kante kodiert das Risiko; ohne Score bleibt sie leer
    tr.tabIndex = 0;
    tr.setAttribute('data-id', String(ev.id));

    var time = el('td', 'c-time', fmt.format(new Date(ev.timestamp)));
    var actionCell = el('td');
    actionCell.appendChild(badge(ACTION_CLASS[ev.action] || 'b-neutral', ev.action));
    var path = el('td', 'c-path', ev.filePath);
    path.title = ev.oldFilePath ? ev.oldFilePath + ' → ' + ev.filePath : ev.filePath;
    var riskCell = el('td');
    if (risk) {
      riskCell.appendChild(badge('b-' + risk, risk));
    } else {
      riskCell.appendChild(el('span', 'c-sub', '–'));
      riskCell.firstChild.setAttribute('aria-label', 'nicht bewertet');
    }

    tr.appendChild(time);
    tr.appendChild(actionCell);
    tr.appendChild(path);
    tr.appendChild(el('td', 'c-srv', ev.serverName));
    tr.appendChild(el('td', 'c-share', ev.shareName));
    tr.appendChild(el('td', 'c-sub', subjectLabel(ev)));
    tr.appendChild(el('td', 'c-sub', ev.attributionState));
    tr.appendChild(riskCell);

    function select() { showDetail(ev, tr); }
    tr.addEventListener('click', select);
    tr.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(); }
    });
    return tr;
  }

  // Klarname (Nutzerentscheidung 2026-12-04, Issue #85); ohne aufgelösten Namen das Pseudonym
  function subjectLabel(ev) {
    return ev.subjectName ? ev.subjectName : '#' + ev.subjectId;
  }

  function showDetail(ev, tr) {
    var prev = tbody.querySelector('tr.sel');
    if (prev) prev.classList.remove('sel');
    tr.classList.add('sel');
    var body = $('detailBody');
    body.textContent = '';
    var pairs = [
      ['Ledger-Id', ev.id], ['Zeit (UTC)', ev.timestamp], ['Aktion', ev.action], ['Dateipfad', ev.filePath],
      ['Alter Pfad', ev.oldFilePath || '–'], ['Pfad gekürzt', ev.pathTruncated ? 'ja' : 'nein'],
      ['Server', ev.serverName], ['Freigabe', ev.shareName], ['Benutzer', subjectLabel(ev)], ['Subjekt-Id (Pseudonym)', ev.subjectId],
      ['Zuordnung', ev.attributionState], ['Konfidenz', ev.correlationConfidence],
      ['Risiko', ev.riskLevel || 'nicht bewertet'],
      ['Anomalie-Score', formatScore(ev.anomalyScore)],
      ['Verdächtig', ev.isSuspicious === null || ev.isSuspicious === undefined ? '–' : (ev.isSuspicious ? 'ja' : 'nein')]
    ];
    pairs.forEach(function (p) {
      var d = el('div');
      d.appendChild(el('div', 'pk', p[0]));
      d.appendChild(el('div', 'pv', p[1]));
      body.appendChild(d);
    });
    $('detail').hidden = false;
  }

  function refreshState() {
    var n = tbody.children.length;
    $('countText').textContent = n + (n === 1 ? ' Zeile' : ' Zeilen');
    $('emptyState').hidden = n !== 0;
    $('moreBtn').hidden = nextCursor === null;
  }

  function register(ev, tr) {
    rowsById.set(ev.id, tr);
    dataById.set(ev.id, ev);
    if (ev.id > lastSeenId) lastSeenId = ev.id;
    if (oldestId === 0 || ev.id < oldestId) oldestId = ev.id;
  }

  function prependLive(ev) {
    if (rowsById.has(ev.id)) return;
    if (!matches(ev)) { if (ev.id > lastSeenId) lastSeenId = ev.id; return; }
    var tr = buildRow(ev);
    tr.classList.add('is-new');
    tbody.insertBefore(tr, tbody.firstChild);
    register(ev, tr);
    while (tbody.children.length > MAX_ROWS) {
      var last = tbody.lastChild;
      var id = Number(last.getAttribute('data-id'));
      rowsById.delete(id); dataById.delete(id);
      tbody.removeChild(last);
    }
    if (tbody.children.length >= MAX_ROWS) {
      // abgeschnittene Zeilen bleiben über „Ältere laden“ erreichbar
      nextCursor = Number(tbody.lastChild.getAttribute('data-id'));
    }
    announce();
    refreshState();
  }

  // Sammelt Meldungen für Screenreader, damit ein Schwall neuer Zeilen nicht jede einzeln vorliest
  function announce() {
    pendingAnnounce++;
    if (announceTimer) return;
    announceTimer = setTimeout(function () {
      $('liveRegion').textContent = pendingAnnounce + (pendingAnnounce === 1 ? ' neues Ereignis' : ' neue Ereignisse');
      pendingAnnounce = 0; announceTimer = null;
    }, 1500);
  }

  function matches(ev) {
    if (current.serverId && String(ev.serverId) !== current.serverId) return false;
    if (current.shareId && String(ev.shareId) !== current.shareId) return false;
    if (current.action && ev.action !== current.action) return false;
    if (current.attribution && ev.attributionState !== current.attribution) return false;
    if (current.subjectId && String(ev.subjectId) !== current.subjectId) return false;
    var t = Date.parse(ev.timestamp);
    if (current.from && t < Date.parse(current.from)) return false;
    if (current.to && t > Date.parse(current.to)) return false;
    return true;
  }

  function readFilters() {
    var f = {};
    var map = { serverId: 'f-server', shareId: 'f-share', action: 'f-action', attribution: 'f-attribution', subjectId: 'f-subject' };
    Object.keys(map).forEach(function (k) {
      var v = $(map[k]).value.trim();
      if (v) f[k] = v;
    });
    ['from', 'to'].forEach(function (k) {
      var v = $('f-' + k).value;
      if (v) { var d = new Date(v); if (!isNaN(d.getTime())) f[k] = d.toISOString(); }
    });
    return f;
  }

  function query(extra) {
    var p = new URLSearchParams();
    Object.keys(current).forEach(function (k) { p.set(k, current[k]); });
    p.set('pageSize', '100');
    if (extra) Object.keys(extra).forEach(function (k) { p.set(k, extra[k]); });
    return '/api/events?' + p.toString();
  }

  function getJson(url) {
    return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) {
      if (!r.ok) throw new Error('http ' + r.status);
      return r.json();
    });
  }

  function reload() {
    setError('');
    return getJson(query()).then(function (page) {
      tbody.textContent = '';
      rowsById.clear(); dataById.clear();
      oldestId = 0;
      var keepSeen = lastSeenId;
      page.items.forEach(function (ev) { var tr = buildRow(ev); tbody.appendChild(tr); register(ev, tr); });
      if (keepSeen > lastSeenId) lastSeenId = keepSeen;
      nextCursor = page.nextCursor;
      $('detail').hidden = true;
      refreshState();
    }).catch(function () {
      setError('Ereignisse konnten nicht geladen werden. Bitte erneut versuchen.');
    });
  }

  function loadMore() {
    if (nextCursor === null) return;
    getJson(query({ before: String(nextCursor) })).then(function (page) {
      page.items.forEach(function (ev) {
        if (rowsById.has(ev.id)) return;
        var tr = buildRow(ev); tbody.appendChild(tr); register(ev, tr);
      });
      nextCursor = page.nextCursor;
      refreshState();
    }).catch(function () { setError('Ältere Ereignisse konnten nicht geladen werden.'); });
  }

  function fillSelect(sel, items) {
    items.forEach(function (i) {
      var o = document.createElement('option');
      o.value = String(i.id);
      o.textContent = i.name;
      sel.appendChild(o);
    });
  }

  function formatScore(score) {
    if (score === null || score === undefined) return '–';
    if (anomalyThreshold === null || score < anomalyThreshold) return String(score);
    return score + ' (ab Schwellwert ' + anomalyThreshold + ')';
  }

  function loadDisplay() {
    return getJson('/api/events/display').then(function (d) {
      if (typeof d.anomalyScoreThreshold === 'number') anomalyThreshold = d.anomalyScoreThreshold;
    }).catch(function () { /* ohne Schwellwert nur den Score anzeigen */ });
  }

  function loadLookups() {
    loadDisplay();
    getJson('/api/events/subjects').then(function (list) {
      fillSelect($('f-subject'), list);
    }).catch(function () { /* ohne Namensliste bleibt nur „Alle“ */ });
    return getJson('/api/events/lookups').then(function (l) {
      fillSelect($('f-server'), l.servers);
      fillSelect($('f-share'), l.shares);
    }).catch(function () { /* Filterlisten sind optional */ });
  }

  // Nach (Re-)Connect: Gruppe neu abonnieren, dann verpasste Zeilen ab der letzten gesehenen Id holen.
  function resumeFeed() {
    return connection.invoke('SubscribeToAll').then(function () {
      if (lastSeenId === 0) return null;
      return connection.invoke('Resume', lastSeenId);
    }).then(function (res) {
      if (!res) return;
      if (res.status === 'replayed') {
        res.events.forEach(prependLive);
      } else {
        reload(); // zu viel verpasst: über REST neu laden
      }
    });
  }

  function startFeed() {
    if (typeof signalR === 'undefined') { setLive('closed', 'OFFLINE'); return; }
    connection = new signalR.HubConnectionBuilder()
      .withUrl('/hubs/audit')
      .withAutomaticReconnect([0, 2000, 5000, 10000, 30000])
      .build();
    connection.on('ReceiveAuditEvent', function (ev) { if ($('liveToggle').checked) prependLive(ev); });
    connection.onreconnecting(function () { setLive('reconnecting', 'VERBINDE'); });
    connection.onreconnected(function () {
      setLive('open', 'LIVE');
      resumeFeed().catch(function () { reload(); });
    });
    connection.onclose(function () { setLive('closed', 'OFFLINE'); });
    connection.start().then(function () { setLive('open', 'LIVE'); return resumeFeed(); })
      .catch(function () { setLive('closed', 'OFFLINE'); });
  }

  function apply() { current = readFilters(); reload(); }

  $('filters').addEventListener('submit', function (e) { e.preventDefault(); apply(); });
  $('filters').addEventListener('reset', function () { setTimeout(apply, 0); });
  $('moreBtn').addEventListener('click', loadMore);

  loadLookups();
  current = readFilters();
  reload().then(startFeed);
})();
