// site.js – gemeinsames Verhalten der Web-Shell (Spec Component 4b).
// Theme-Umschalter: wechselt zwischen dunkel (Standard) und hell und speichert
// die Wahl unter localStorage 'sfam-theme'. Das Bootstrap-Skript im <head> von
// _Layout.cshtml wendet die gespeicherte Wahl vor dem ersten Rendern an.
(function () {
  'use strict';
  var btn = document.getElementById('themeBtn');
  if (!btn) return;
  function theme() { return document.documentElement.getAttribute('data-theme') || 'dark'; }
  function sync() { btn.setAttribute('aria-pressed', theme() === 'light' ? 'true' : 'false'); }
  btn.addEventListener('click', function () {
    var next = theme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('sfam-theme', next); } catch (e) { /* Speicher nicht verfügbar: Wahl gilt nur für diese Seite */ }
    sync();
  });
  sync();
})();
