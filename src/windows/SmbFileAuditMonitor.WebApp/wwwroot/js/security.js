// security.js – Sicherheits- & Integritätsseite (Issue #28): Ledger-Status, Verlauf, Dead-Letter-Übersicht und
// Live-Alarm per SignalR (LedgerTamperAlert / LedgerVerified). Sicherheit: Werte nur über textContent, nie als HTML.
(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var statusBox = $('ledgerStatus');
  if (!statusBox) return;

  var fmt = new Intl.DateTimeFormat('de-DE', { dateStyle: 'short', timeStyle: 'medium' });
  function when(v) { return v ? fmt.format(new Date(v)) : '–'; }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function announce(msg) { $('liveRegion').textContent = msg; }

  function setError(msg) {
    var box = $('errorBox');
    box.textContent = msg || '';
    box.hidden = !msg;
  }

  function showAlert(detail) {
    $('alertText').textContent = detail ? ' ' + detail : '';
    $('alertBox').hidden = false;
  }

  function setState(state, label) {
    statusBox.setAttribute('data-state', state);
    $('statusText').textContent = label;
    document.dispatchEvent(new CustomEvent('sfam-ledger', { detail: { state: state } }));
  }

  function getJson(url) {
    return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  function loadStatus() {
    return getJson('/api/ledger/status').then(function (s) {
      $('lastVerifiedOn').textContent = when(s.lastVerifiedOn);
      $('digestSource').textContent = s.digestSource || '–';
      $('nextVerification').textContent = s.configured ? when(s.nextScheduledVerification) : 'nicht konfiguriert';
      if (s.lastResult === 'Passed') {
        setState('ok', 'Ledger intakt: letzte Prüfung bestanden');
        $('alertBox').hidden = true;
      } else if (s.lastResult === 'TamperDetected') {
        setState('alert', 'MANIPULATION ERKANNT');
        showAlert(s.lastFailureDetail);
      } else {
        setState('unknown', 'Noch keine Prüfung aufgezeichnet');
      }
    });
  }

  function loadHistory() {
    return getJson('/api/ledger/history?page=1&pageSize=20').then(function (h) {
      var body = $('historyRows');
      body.replaceChildren();
      h.items.forEach(function (i) {
        var tr = el('tr', i.succeeded ? '' : 'fail');
        tr.appendChild(el('td', 'c-time', when(i.verifiedOn)));
        tr.appendChild(el('td', '', i.succeeded ? 'Bestanden' : 'MANIPULATION'));
        tr.appendChild(el('td', 'c-sub', i.triggerType === 'OnDemand' ? 'Manuell' : 'Geplant'));
        tr.appendChild(el('td', 'c-sub', i.durationMs + ' ms'));
        var src = el('td', 'c-path', i.digestSource || '–');
        src.title = i.digestSource || '';
        tr.appendChild(src);
        var detail = el('td', 'c-sub', i.failureDetail || '');
        detail.title = i.failureDetail || '';
        tr.appendChild(detail);
        body.appendChild(tr);
      });
      $('historyEmpty').hidden = h.items.length > 0;
    });
  }

  function loadDeadLetters() {
    return getJson('/api/deadletters').then(function (d) {
      $('dlPending').textContent = d.pending;
      $('dlReplayed').textContent = d.replayed;
      $('dlDiscarded').textContent = d.discarded;
      var body = $('deadLetterRows');
      body.replaceChildren();
      d.items.forEach(function (i) {
        var tr = el('tr');
        tr.appendChild(el('td', 'c-sub', '#' + i.id));
        tr.appendChild(el('td', 'c-time', when(i.capturedOn)));
        tr.appendChild(el('td', 'c-srv', '#' + i.serverId));
        var reason = el('td', 'c-path', i.failureReason);
        reason.title = i.failureReason;
        tr.appendChild(reason);
        tr.appendChild(el('td', 'c-sub', i.attemptCount));
        body.appendChild(tr);
      });
      $('deadLetterEmpty').hidden = d.items.length > 0;
    });
  }

  function reload() {
    setError('');
    return Promise.all([loadStatus(), loadHistory(), loadDeadLetters()]).catch(function () {
      setError('Daten konnten nicht geladen werden.');
    });
  }

  var verifyBtn = $('verifyBtn');
  if (verifyBtn) {
    verifyBtn.addEventListener('click', function () {
      verifyBtn.disabled = true;
      setError('');
      fetch('/api/ledger/verify', { method: 'POST', credentials: 'same-origin' }).then(function (r) {
        if (r.status !== 202) throw new Error('HTTP ' + r.status);
        announce('Prüfung angefordert. Das Ergebnis erscheint, sobald sie abgeschlossen ist.');
      }).catch(function () {
        setError('Die Prüfung konnte nicht angefordert werden.');
      }).then(function () {
        window.setTimeout(function () { verifyBtn.disabled = false; }, 3000);
      });
    });
  }

  function setLive(state, text) {
    $('liveState').setAttribute('data-state', state);
    $('liveText').textContent = text;
  }

  function connect() {
    if (typeof signalR === 'undefined') { setLive('closed', 'OFFLINE'); return; }
    var connection = new signalR.HubConnectionBuilder()
      .withUrl('/hubs/audit')
      .withAutomaticReconnect()
      .build();
    connection.on('LedgerTamperAlert', function (dto) {
      setState('alert', 'MANIPULATION ERKANNT');
      showAlert(dto && dto.failureDetail);
      announce('Achtung: Manipulation am Ledger erkannt.');
      reload();
    });
    connection.on('LedgerVerified', function () {
      announce('Ledger-Prüfung bestanden.');
      reload();
    });
    connection.onreconnecting(function () { setLive('reconnecting', 'VERBINDE'); });
    connection.onreconnected(function () { setLive('open', 'LIVE'); reload(); });
    connection.onclose(function () { setLive('closed', 'OFFLINE'); });
    connection.start().then(function () { setLive('open', 'LIVE'); }).catch(function () { setLive('closed', 'OFFLINE'); });
  }

  reload();
  connect();
})();
