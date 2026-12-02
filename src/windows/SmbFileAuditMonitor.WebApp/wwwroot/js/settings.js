// settings.js – Einstellungsseite (Issue #31): Umgebungsschlüssel nur lesend, Engine-/Anzeigeparameter für Admins änderbar.
// Sicherheit: Daten werden ausschließlich über textContent bzw. value geschrieben, nie als HTML.
(function () {
  'use strict';

  var F = window.Fleet;
  var rows = document.getElementById('settingRows');
  if (!rows || !F) return;

  var admin = F.isAdmin('settingsPanel');
  var form = document.getElementById('settingsForm');
  var saveBtn = document.getElementById('saveBtn');
  var status = document.getElementById('statusBox');
  var current = {};   // Schlüssel -> wirksamer Wert laut Server
  var inputs = {};    // Schlüssel -> Eingabefeld
  var errors = {};    // Schlüssel -> Fehlerausgabe

  function say(msg) { status.textContent = msg || ''; }

  function put(values) {
    return fetch('/api/settings', {
      method: 'PUT', credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ values: values })
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (body) {
        if (!r.ok) { var e = new Error('http ' + r.status); e.body = body; throw e; }
        return body;
      });
    });
  }

  function renderEnv(view) {
    var tbody = document.getElementById('envRows');
    tbody.textContent = '';
    document.getElementById('envName').textContent = view.environmentName || '–';
    view.environment.forEach(function (e) {
      var tr = F.el('tr');
      tr.appendChild(F.el('td', null, e.label));
      tr.appendChild(F.el('td', 'c-sub', e.key));
      tr.appendChild(F.el('td', 'c-sub', e.value === null || e.value === undefined ? 'nicht gesetzt' : e.value));
      tbody.appendChild(tr);
    });
  }

  function editor(s) {
    var input = document.createElement('input');
    input.className = 'set-input';
    input.id = 'set-' + s.key.replace(/[^A-Za-z0-9]/g, '-');
    input.setAttribute('aria-label', s.label);
    if (s.kind === 'Toggle') {
      input.type = 'checkbox';
      input.className = '';
      input.checked = s.value === 'true';
    } else {
      input.type = 'number';
      input.min = String(s.min);
      input.max = String(s.max);
      input.step = s.kind === 'Fraction' ? 'any' : '1';
      input.value = s.value;
    }
    return input;
  }

  function valueOf(key) {
    var input = inputs[key];
    return input.type === 'checkbox' ? (input.checked ? 'true' : 'false') : input.value.trim();
  }

  function row(s) {
    var tr = F.el('tr', s.isOverridden ? 'set-overridden' : '');
    tr.appendChild(F.el('td', null, s.group));
    tr.appendChild(F.el('td', null, s.label));
    var cell = F.el('td');
    if (admin) {
      var input = editor(s);
      var err = F.el('span', 'set-err');
      err.id = input.id + '-err';
      input.setAttribute('aria-describedby', err.id);
      inputs[s.key] = input;
      errors[s.key] = err;
      cell.appendChild(input);
      cell.appendChild(err);
    } else {
      cell.appendChild(F.el('span', 'c-sub', s.value));
    }
    tr.appendChild(cell);
    tr.appendChild(F.el('td', 'c-sub', s.defaultValue));
    tr.appendChild(F.el('td', 'c-sub', s.changedBy || '–'));
    tr.appendChild(F.el('td', 'c-sub', F.time(s.changedOn)));
    var act = F.el('td');
    if (admin && s.isOverridden) {
      var btn = F.el('button', 'ctrl', 'Standard');
      btn.type = 'button';
      btn.setAttribute('aria-label', s.label + ' auf Standard zurücksetzen');
      btn.addEventListener('click', function () {
        if (!window.confirm('„' + s.label + '“ auf den Standardwert ' + s.defaultValue + ' zurücksetzen? Die Änderung wird protokolliert.')) return;
        btn.disabled = true;
        var values = {};
        values[s.key] = null;
        submit(values).catch(function () { btn.disabled = false; });
      });
      act.appendChild(btn);
    }
    tr.appendChild(act);
    return tr;
  }

  function render(view) {
    renderEnv(view);
    rows.textContent = '';
    current = {}; inputs = {}; errors = {};
    view.settings.forEach(function (s) {
      current[s.key] = s.value;
      rows.appendChild(row(s));
    });
    document.getElementById('saveBar').hidden = !admin;
  }

  function showErrors(body) {
    var list = (body && body.errors) || {};
    Object.keys(errors).forEach(function (k) {
      var msgs = list[k];
      errors[k].textContent = msgs ? msgs.join(' ') : '';
      inputs[k].setAttribute('aria-invalid', msgs ? 'true' : 'false');
    });
  }

  function submit(values) {
    F.setError('');
    say('');
    return put(values).then(function (result) {
      render(result.view);
      say(result.changed.length === 0 ? 'Keine Änderung.' :
        (result.changed.length === 1 ? '1 Einstellung gespeichert.' : result.changed.length + ' Einstellungen gespeichert.'));
    }).catch(function (e) {
      showErrors(e.body);
      F.setError(e.body && e.body.title ? e.body.title : 'Speichern fehlgeschlagen.');
      throw e;
    });
  }

  function load() {
    F.setError('');
    return F.getJson('/api/settings').then(render)
      .catch(function () { F.setError('Einstellungen konnten nicht geladen werden.'); });
  }

  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    if (!admin) return;
    var values = {};
    Object.keys(inputs).forEach(function (k) {
      var v = valueOf(k);
      if (v !== current[k]) values[k] = v;
    });
    var count = Object.keys(values).length;
    if (count === 0) { say('Keine Änderung.'); return; }
    if (!window.confirm(count + (count === 1 ? ' Einstellung' : ' Einstellungen') + ' ändern? Die Änderung wird protokolliert.')) return;
    saveBtn.disabled = true;
    submit(values).catch(function () { /* Fehler bereits angezeigt */ }).then(function () { saveBtn.disabled = false; });
  });

  document.getElementById('refreshBtn').addEventListener('click', load);
  load();
})();
