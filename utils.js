/**
 * utils.js — Module utilitaires pour PRONASEF BD Semences Forestières
 * Formatage, persistance localStorage, export, helpers DOM
 */

'use strict';

const Utils = (() => {

  // ─── Formatage ────────────────────────────────────────────────────────────
  function fmtNum(n) {
    if (n === null || n === undefined || n === '') return '—';
    const num = typeof n === 'string' ? parseFloat(n) : n;
    if (isNaN(num)) return '—';
    return num.toLocaleString('fr-FR');
  }

  function fmtDate(d) {
    if (!d) return '—';
    const parts = d.split('-');
    if (parts.length !== 3) return d;
    return `${parts[2]}/${parts[1]}/${parts[0]}`;
  }

  function fmtMontant(n) {
    if (!n && n !== 0) return '—';
    return fmtNum(n) + ' FCFA';
  }

  function fmtPoids(n) {
    if (!n && n !== 0) return '—';
    return fmtNum(n) + ' kg';
  }

  // ─── Badge germination ────────────────────────────────────────────────────
  function badgeGerm(taux) {
    if (taux === null || taux === undefined) return '<span class="badge badge-orange">—</span>';
    if (taux >= 85) return `<span class="badge badge-green">★ ${taux}%</span>`;
    if (taux >= 70) return `<span class="badge badge-blue">${taux}%</span>`;
    if (taux >= 50) return `<span class="badge badge-orange">${taux}%</span>`;
    return `<span class="badge badge-red">${taux}%</span>`;
  }

  // ─── Persistance localStorage ─────────────────────────────────────────────
  const STORAGE_KEY = 'pronasef_db_v1';

  function saveDB(db) {
    try {
      const json = JSON.stringify(db);
      localStorage.setItem(STORAGE_KEY, json);
      return true;
    } catch (e) {
      console.warn('[Utils] Erreur sauvegarde localStorage:', e);
      return false;
    }
  }

  function loadDB() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      // Validation minimale de structure
      if (typeof parsed !== 'object' || !parsed.especes || !parsed.lots) return null;
      return parsed;
    } catch (e) {
      console.warn('[Utils] Erreur chargement localStorage:', e);
      return null;
    }
  }

  function clearDB() {
    try { localStorage.removeItem(STORAGE_KEY); return true; }
    catch (e) { return false; }
  }

  function exportDBJSON(db) {
    const json = JSON.stringify(db, null, 2);
    const blob = new Blob([json], { type: 'application/json;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `pronasef_sauvegarde_${dateStamp()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function importDBJSON(file, onSuccess, onError) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (e) => {
      try {
        const data = JSON.parse(e.target.result);
        if (typeof data !== 'object' || !data.especes || !data.lots) {
          onError('Fichier JSON invalide ou structure incorrecte.');
          return;
        }
        onSuccess(data);
      } catch (err) {
        onError('Impossible de lire le fichier JSON : ' + err.message);
      }
    };
    reader.readAsText(file, 'UTF-8');
  }

  // ─── Export CSV renforcé ──────────────────────────────────────────────────
  function exportCSV(arr, filename) {
    if (!arr || !arr.length) return false;
    const keys = Object.keys(arr[0]);
    const header = keys.join(';');
    const rows = arr.map(r =>
      keys.map(k => {
        let v = r[k];
        if (v === null || v === undefined) v = '';
        v = String(v).replace(/"/g, '""'); // échapper les guillemets
        return `"${v}"`;
      }).join(';')
    );
    const csv = '\uFEFF' + [header, ...rows].join('\n'); // BOM UTF-8 pour Excel
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename || `export_${dateStamp()}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
    return true;
  }

  // ─── Parser CSV robuste ───────────────────────────────────────────────────
  function parseCSVLine(line) {
    const result = [];
    let cur = '', inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; }
        else inQuotes = !inQuotes;
      } else if ((ch === ',' || ch === ';') && !inQuotes) {
        result.push(cur.trim()); cur = '';
      } else {
        cur += ch;
      }
    }
    result.push(cur.trim());
    return result;
  }

  // ─── Date stamp ──────────────────────────────────────────────────────────
  function dateStamp() {
    const d = new Date();
    return `${d.getFullYear()}${String(d.getMonth()+1).padStart(2,'0')}${String(d.getDate()).padStart(2,'0')}`;
  }

  // ─── Tri tableau ──────────────────────────────────────────────────────────
  function sortArr(arr, field, dir = 'asc') {
    if (!field) return arr;
    return [...arr].sort((a, b) => {
      const av = String(a[field] || '');
      const bv = String(b[field] || '');
      const cmp = av.localeCompare(bv, 'fr', { numeric: true });
      return dir === 'asc' ? cmp : -cmp;
    });
  }

  // ─── Pagination ───────────────────────────────────────────────────────────
  function paginate(arr, page = 1, perPage = 10) {
    const total = arr.length;
    const pages = Math.ceil(total / perPage);
    const safePage = Math.max(1, Math.min(page, pages || 1));
    const start = (safePage - 1) * perPage;
    return { rows: arr.slice(start, start + perPage), total, page: safePage, pages };
  }

  // ─── Recherche ────────────────────────────────────────────────────────────
  function filterArr(arr, fields, term) {
    if (!term || !term.trim()) return arr;
    const q = term.trim().toLowerCase();
    return arr.filter(row =>
      fields.some(f => String(row[f] || '').toLowerCase().includes(q))
    );
  }

  // ─── Toast notification ───────────────────────────────────────────────────
  function toast(msg, type = 'success', duration = 3500) {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const t = document.createElement('div');
    t.className = `toast ${type}`;
    const icon = type === 'success' ? '✓' : type === 'error' ? '✕' : '⚠';
    t.textContent = `${icon} ${msg}`;
    container.appendChild(t);
    setTimeout(() => t.remove(), duration);
  }

  // ─── Confirmation sécurisée ───────────────────────────────────────────────
  function confirmAction(message) {
    return window.confirm(message);
  }

  // ─── Export public ────────────────────────────────────────────────────────
  return {
    fmtNum, fmtDate, fmtMontant, fmtPoids,
    badgeGerm,
    saveDB, loadDB, clearDB,
    exportDBJSON, importDBJSON,
    exportCSV,
    parseCSVLine,
    dateStamp,
    sortArr, paginate, filterArr,
    toast, confirmAction,
  };

})();

window.Utils = Utils;
