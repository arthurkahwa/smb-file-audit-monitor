// ml.js – ML-Insights (Issue #33/#70, Spec Component 4 „ML intelligence summary page“).
// Lädt /api/ml/* alle 60 Sekunden, zeichnet die Diagramme mit Chart.js und nimmt alle Farben aus den Theme-Tokens
// (theme.css). Beim Wechsel hell/dunkel werden die Diagramme mit den neuen Tokens neu gezeichnet.
// Werte gelangen nur per textContent ins DOM; die API liefert den Klarnamen (Issue #85), ohne Namen das Pseudonym.
(function () {
  'use strict';

  var REFRESH_MS = 60000;
  var charts = {};
  var last = {};
  var hoursSelect = document.getElementById('mlHours');
  var health = document.getElementById('modelHealth');
  var canAct = health && health.getAttribute('data-can-act') === 'true';
  var de = new Intl.NumberFormat('de-DE');

  function token(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }
  function alpha(color, a) {
    return 'color-mix(in srgb, ' + color + ' ' + Math.round(a * 100) + '%, transparent)';
  }
  // Feste Farbsemantik (Spec 4b): Low → --debug, Medium → --warn, High/Critical → --err; Normalaktivität → --info
  function palette() {
    return {
      text: token('--muted'), grid: token('--border-soft'), info: token('--info'), warn: token('--warn'),
      err: token('--err'), debug: token('--debug'), surface: token('--surface')
    };
  }

  function getJson(url) {
    return fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    });
  }

  function showError(message) {
    var box = document.getElementById('errorBox');
    box.textContent = message;
    box.hidden = !message;
  }

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el) el.textContent = value === null || value === undefined || value === '' ? '–' : String(value);
  }

  function fmtTime(iso) {
    return iso ? new Date(iso).toLocaleString('de-DE') : '–';
  }

  function hourLabel(iso) {
    var d = new Date(iso);
    return d.toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' }) + ' ' +
      d.toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });
  }

  function axes(p, yMax) {
    var y = { beginAtZero: true, ticks: { color: p.text }, grid: { color: p.grid } };
    if (yMax) y.max = yMax;
    return { x: { ticks: { color: p.text, maxRotation: 0, autoSkip: true }, grid: { display: false } }, y: y };
  }

  function draw(name, config) {
    if (charts[name]) charts[name].destroy();
    charts[name] = new Chart(document.getElementById(name), config);
  }

  function renderTrend(points) {
    var p = palette();
    draw('trendChart', {
      type: 'line',
      data: {
        labels: points.map(function (x) { return hourLabel(x.hour); }),
        datasets: [
          { label: 'Ereignisse', data: points.map(function (x) { return x.total; }), borderColor: p.info, backgroundColor: alpha(p.info, 0.18), fill: true, tension: 0.25, pointRadius: 0 },
          { label: 'Verdächtig', data: points.map(function (x) { return x.suspicious; }), borderColor: p.warn, backgroundColor: p.warn, fill: false, tension: 0.25, pointRadius: 2 }
        ]
      },
      options: { responsive: true, maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
        plugins: { legend: { labels: { color: p.text } } }, scales: axes(p) }
    });
  }

  function renderAnomaly(points, threshold) {
    var p = palette();
    draw('anomalyChart', {
      type: 'line',
      data: {
        labels: points.map(function (x) { return hourLabel(x.hour); }),
        datasets: [
          { label: 'Maximum', data: points.map(function (x) { return x.maxScore; }), borderColor: p.err, backgroundColor: alpha(p.err, 0.12), fill: true, tension: 0.2,
            pointRadius: points.map(function (x) { return x.maxScore >= threshold ? 3 : 0; }) },
          { label: 'Mittel', data: points.map(function (x) { return x.avgScore; }), borderColor: p.info, fill: false, tension: 0.2, pointRadius: 0 },
          { label: 'Schwellwert', data: points.map(function () { return threshold; }), borderColor: p.warn, borderDash: [6, 4], fill: false, pointRadius: 0 }
        ]
      },
      options: { responsive: true, maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
        plugins: { legend: { labels: { color: p.text } } }, scales: axes(p, 1) }
    });
  }

  function renderRisk(byRisk) {
    var p = palette();
    var levels = ['Low', 'Medium', 'High', 'Critical'];
    draw('riskChart', {
      type: 'doughnut',
      data: {
        labels: levels,
        datasets: [{ data: levels.map(function (l) { return byRisk[l] || 0; }), backgroundColor: [p.debug, p.warn, p.err, p.err],
          borderColor: p.surface, borderWidth: 2 }]
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: p.text } } } }
    });
  }

  function badge(level) {
    var span = document.createElement('span');
    var lvl = ['Low', 'Medium', 'High', 'Critical'].indexOf(level) >= 0 ? level : 'Low';
    span.className = 'badge b-' + lvl;
    var dot = document.createElement('span');
    dot.className = 'bd';
    span.appendChild(dot);
    span.appendChild(document.createTextNode(lvl));
    return span;
  }

  function cell(tr, text, cls) {
    var td = document.createElement('td');
    if (cls) td.className = cls;
    if (text instanceof Node) td.appendChild(text); else td.textContent = text;
    tr.appendChild(td);
    return td;
  }

  function renderRisky(rows) {
    var body = document.getElementById('riskyRows');
    body.replaceChildren();
    rows.forEach(function (r) {
      var tr = document.createElement('tr');
      tr.className = 'row lvl-' + (r.riskLevel || 'Low');
      cell(tr, r.filePath, 'c-path');
      cell(tr, r.subjectName || '#' + r.subjectId, 'c-user');
      cell(tr, badge(r.riskLevel));
      cell(tr, r.score.toFixed(2), 'score r-' + (r.riskLevel || 'Low')).style.textAlign = 'right';
      body.appendChild(tr);
    });
    document.getElementById('riskyEmpty').hidden = rows.length > 0;
  }

  function renderUsers(rows) {
    var body = document.getElementById('userRows');
    body.replaceChildren();
    rows.forEach(function (u) {
      var tr = document.createElement('tr');
      cell(tr, u.subjectName || '#' + u.subjectId, 'c-user');
      cell(tr, de.format(u.count)).style.textAlign = 'right';
      cell(tr, u.avgScore.toFixed(2)).style.textAlign = 'right';
      body.appendChild(tr);
    });
    document.getElementById('usersEmpty').hidden = rows.length > 0;
  }

  var MODES = { Model: 'Modell', Baseline: 'Basislinie (Regeln)', Disabled: 'Deaktiviert' };

  function renderHealth(h) {
    setText('mhMode', MODES[h.scoringMode] || h.scoringMode);
    setText('mhVersion', h.activeModelVersion);
    setText('mhTrained', h.modelTrainedOn ? fmtTime(h.modelTrainedOn) : '–');
    setText('mhCount', h.modelTrainingEventCount !== null && h.modelTrainingEventCount !== undefined ? de.format(h.modelTrainingEventCount) : '–');
    setText('mhAlertRate', h.modelTrainingAlertRate !== null && h.modelTrainingAlertRate !== undefined ? (h.modelTrainingAlertRate * 100).toFixed(2) + ' %' : '–');
    setText('mhThreshold', h.anomalyScoreThreshold.toFixed(2));
    setText('mhOutcome', h.lastTrainingOn ? fmtTime(h.lastTrainingOn) + ' – ' + (h.lastTrainingOutcome || '') : '–');
    setText('mhNext', h.retrainPending ? 'angefordert' : fmtTime(h.nextRetrainOn));
    setText('mhScoring', h.lastScoringRunOn ? fmtTime(h.lastScoringRunOn) + ' (' + de.format(h.lastScoredCount) + ' neu' + (h.lastError ? ', Fehler: ' + h.lastError : '') + ')' : '–');
    setText('mhMin', de.format(h.minTrainingEvents));
    setText('mlBacklog', h.unscoredBacklog !== null && h.unscoredBacklog !== undefined ? de.format(h.unscoredBacklog) : '–');
    var btn = document.getElementById('retrainBtn');
    btn.hidden = !canAct || !h.enabled;
    btn.disabled = h.retrainPending;
    btn.setAttribute('aria-busy', h.retrainPending ? 'true' : 'false');
  }

  function renderAll() {
    if (typeof Chart === 'undefined') {
      showError('Diagrammbibliothek (Chart.js über cdnjs) nicht geladen – Tabellen und Kennzahlen bleiben verfügbar.');
    } else {
      if (last.trends) renderTrend(last.trends);
      if (last.anomaly && last.health) renderAnomaly(last.anomaly, last.health.anomalyScoreThreshold);
      if (last.summary) renderRisk(last.summary.byRisk || {});
    }
  }

  function load() {
    var hours = hoursSelect.value;
    return Promise.all([
      getJson('/api/ml/summary'),
      getJson('/api/ml/trends?hours=' + hours),
      getJson('/api/ml/anomaly-timeline?hours=' + hours),
      getJson('/api/ml/top-risky?limit=10'),
      getJson('/api/ml/top-users?limit=10'),
      getJson('/api/ml/model-health')
    ]).then(function (r) {
      last = { summary: r[0], trends: r[1], anomaly: r[2], health: r[5] };
      setText('mlSuspicious', de.format(r[0].suspiciousCount));
      setText('mlHighRisk', de.format(r[0].highRiskCount));
      setText('mlToday', de.format(r[0].todayCount));
      renderRisky(r[3]);
      renderUsers(r[4]);
      renderHealth(r[5]);
      showError('');
      renderAll();
    }).catch(function () {
      showError('ML-Daten konnten nicht geladen werden. Neuer Versuch in 60 Sekunden.');
    });
  }

  document.getElementById('retrainBtn').addEventListener('click', function () {
    var btn = this;
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    fetch('/api/ml/retrain', { method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) {
        document.getElementById('liveRegion').textContent = r.status === 202
          ? 'Neutraining angefordert; es läuft im nächsten Bewertungszyklus.'
          : 'Neutraining nicht möglich (HTTP ' + r.status + ').';
        return load();
      });
  });

  hoursSelect.addEventListener('change', load);
  // Theme-Wechsel: Diagramme mit den Tokens des neuen Themes neu zeichnen
  new MutationObserver(renderAll).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

  load();
  setInterval(load, REFRESH_MS);
})();
