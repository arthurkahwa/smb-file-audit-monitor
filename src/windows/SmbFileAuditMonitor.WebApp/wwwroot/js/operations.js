// operations.js – Betriebsseite (Issue #30): Dead-Letter-Warteschlange mit Replay/Verwerfen und Abgleich-Abdeckung.
// Sicherheit: Werte nur über textContent, nie als HTML. Aktionen nur, wenn die Seite sie freigibt (Admin).
(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var panel = $('deadLetterPanel');
  if (!panel) return;

  var canAct = panel.getAttribute('data-can-act') === 'true';
  var pageSize = 25;
  var page = 1;
  var pendingDiscardId = null;

  var fmt = new Intl.DateTimeFormat('de-DE', { dateStyle: 'short', timeStyle: 'medium' });
  function when(v) { return v ? fmt.format(new Date(v)) : '–'; }

  var statusLabel = { Pending: 'Offen', Replayed: 'Eingespielt', Discarded: 'Verworfen' };
  var outcomeText = {
    Replayed: 'Ereignis in das Ledger eingespielt.',
    AlreadyInLedger: 'Ereignis war bereits im Ledger; Eintrag erledigt.',
    AlreadyReplayed: 'Eintrag war bereits eingespielt.',
    Discarded: 'Eintrag verworfen.',
    AlreadyDiscarded: 'Eintrag war bereits verworfen.',
    Unresolved: 'Identität nicht auflösbar; Eintrag bleibt offen.',
    Conflict: 'EventKey gehört einem anderen Server; Eintrag bleibt offen.',
    Invalid: 'Nutzlast unbrauchbar; Eintrag bleibt offen.'
  };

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

  function getJson(url) {
    return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  function post(url, body) {
    return fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : null
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) { return { status: r.status, data: data }; });
    });
  }

  function actionCell(item) {
    var td = el('td', 'ops-act');
    if (item.status !== 'Pending') return td;
    var replay = el('button', 'ctrl', 'Erneut einspielen');
    replay.type = 'button';
    replay.disabled = !canAct;
    if (!canAct) replay.title = 'Nur für Administratoren';
    replay.addEventListener('click', function () { doReplay(item.id, replay); });
    var discard = el('button', 'ctrl ops-danger', 'Verwerfen');
    discard.type = 'button';
    discard.disabled = !canAct;
    if (!canAct) discard.title = 'Nur für Administratoren';
    discard.addEventListener('click', function () { openDiscard(item.id); });
    td.appendChild(replay);
    td.appendChild(discard);
    return td;
  }

  function loadDeadLetters() {
    var status = $('dlStatus').value;
    var url = '/api/ops/dead-letters?page=' + page + '&pageSize=' + pageSize + (status ? '&status=' + encodeURIComponent(status) : '');
    return getJson(url).then(function (d) {
      $('dlPending').textContent = d.pending;
      $('dlReplayed').textContent = d.replayed;
      $('dlDiscarded').textContent = d.discarded;
      var body = $('deadLetterRows');
      body.replaceChildren();
      d.items.forEach(function (i) {
        var tr = el('tr', i.status === 'Pending' ? 'warn' : '');
        tr.appendChild(el('td', 'c-sub', i.id));
        tr.appendChild(el('td', 'c-time', when(i.capturedOn)));
        tr.appendChild(el('td', 'c-sub', i.serverId));
        var reason = el('td', 'c-sub', i.failureReason);
        reason.title = i.failureReason || '';
        tr.appendChild(reason);
        tr.appendChild(el('td', 'c-sub', i.attemptCount));
        tr.appendChild(el('td', 'st', statusLabel[i.status] || i.status));
        tr.appendChild(actionCell(i));
        body.appendChild(tr);
      });
      $('deadLetterEmpty').hidden = d.items.length > 0;
      var pages = Math.max(1, Math.ceil(d.total / pageSize));
      $('dlPageInfo').textContent = 'Seite ' + page + ' von ' + pages;
      $('dlPrev').disabled = page <= 1;
      $('dlNext').disabled = page >= pages;
    });
  }

  function loadReconciliation() {
    return getJson('/api/ops/reconciliation?page=1&pageSize=50').then(function (r) {
      var cov = $('coverageRows');
      cov.replaceChildren();
      r.coverage.forEach(function (c) {
        var tr = el('tr', c.lastStatus === 'Failed' ? 'fail' : (c.coverageOn ? '' : 'warn'));
        tr.appendChild(el('td', 'c-sub', c.serverName));
        tr.appendChild(el('td', '', c.shareName));
        tr.appendChild(el('td', 'c-time', c.coverageOn ? when(c.coverageOn) : 'noch nie'));
        tr.appendChild(el('td', 'c-time', when(c.lastScanOn)));
        tr.appendChild(el('td', 'st', c.lastStatus || '–'));
        tr.appendChild(el('td', 'c-sub', c.totalDiscrepancies));
        cov.appendChild(tr);
      });
      $('coverageEmpty').hidden = r.coverage.length > 0;

      var scans = $('scanRows');
      scans.replaceChildren();
      r.items.forEach(function (s) {
        var tr = el('tr', s.status === 'Failed' ? 'fail' : '');
        tr.appendChild(el('td', 'c-time', when(s.startedOn)));
        tr.appendChild(el('td', 'c-time', when(s.completedOn)));
        tr.appendChild(el('td', '', s.shareName));
        tr.appendChild(el('td', 'c-sub', s.scanType));
        tr.appendChild(el('td', 'c-sub', s.filesScanned));
        tr.appendChild(el('td', 'c-sub', s.discrepanciesFound));
        tr.appendChild(el('td', 'st', s.status));
        tr.appendChild(el('td', 'c-sub', s.error || ''));
        scans.appendChild(tr);
      });
      $('scanEmpty').hidden = r.items.length > 0;
    });
  }

  function report(res) {
    var outcome = res.data && res.data.outcome;
    if (res.status === 200 || res.status === 409) {
      var msg = outcomeText[outcome] || 'Aktion abgeschlossen.';
      if (res.status === 409) setError(msg); else setError('');
      announce(msg);
    } else if (res.status === 404) {
      setError('Eintrag nicht gefunden.');
    } else {
      setError('Die Aktion konnte nicht ausgeführt werden.');
    }
    return loadDeadLetters();
  }

  function doReplay(id, button) {
    button.disabled = true;
    post('/api/ops/dead-letters/' + encodeURIComponent(id) + '/replay').then(report).catch(function () {
      setError('Die Aktion konnte nicht ausgeführt werden.');
      button.disabled = false;
    });
  }

  var dialog = $('discardDialog');
  function openDiscard(id) {
    pendingDiscardId = id;
    $('discardReason').value = '';
    if (typeof dialog.showModal === 'function') dialog.showModal();
    $('discardReason').focus();
  }

  $('discardCancel').addEventListener('click', function () { pendingDiscardId = null; dialog.close(); });
  $('discardForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var reason = $('discardReason').value.trim();
    if (!reason || pendingDiscardId === null) { $('discardReason').focus(); return; }
    var id = pendingDiscardId;
    pendingDiscardId = null;
    dialog.close();
    post('/api/ops/dead-letters/' + encodeURIComponent(id) + '/discard', { reason: reason }).then(report).catch(function () {
      setError('Die Aktion konnte nicht ausgeführt werden.');
    });
  });

  $('dlStatus').addEventListener('change', function () { page = 1; loadDeadLetters().catch(fail); });
  $('dlPrev').addEventListener('click', function () { if (page > 1) { page--; loadDeadLetters().catch(fail); } });
  $('dlNext').addEventListener('click', function () { page++; loadDeadLetters().catch(fail); });

  function fail() { setError('Die Betriebsdaten konnten nicht geladen werden.'); }

  Promise.all([loadDeadLetters(), loadReconciliation()]).catch(fail);
})();
