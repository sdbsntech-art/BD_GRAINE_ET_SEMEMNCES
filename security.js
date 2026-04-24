/**
 * security.js — Module de sécurité pour PRONASEF BD Semences Forestières
 * Assainissement des entrées, validation des données, protection XSS/injection
 */

'use strict';

const Security = (() => {

  // ─── Sanitisation XSS ────────────────────────────────────────────────────
  const HTML_ESCAPES = { '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":"&#x27;", '/':'&#x2F;' };

  function escapeHTML(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"'/]/g, ch => HTML_ESCAPES[ch]);
  }

  // ─── Validation générique ─────────────────────────────────────────────────
  function isNonEmpty(val) { return typeof val === 'string' && val.trim().length > 0; }

  function isAlphaNum(val, maxLen = 20) {
    return /^[A-Z0-9\/\-_]{1,20}$/.test(String(val || '').toUpperCase());
  }

  function isPositiveNumber(val) {
    const n = parseFloat(val);
    return !isNaN(n) && isFinite(n) && n >= 0;
  }

  function isPercentage(val) {
    const n = parseFloat(val);
    return !isNaN(n) && n >= 0 && n <= 100;
  }

  function isValidDate(val) {
    if (!val) return true; // dates optionnelles
    return /^\d{4}-\d{2}-\d{2}$/.test(val) && !isNaN(Date.parse(val));
  }

  function isValidCountryCode(val) {
    return /^[A-Z]{2,4}$/.test(String(val || '').toUpperCase());
  }

  // ─── Validators par entité ────────────────────────────────────────────────
  const validators = {

    espece(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeespece)) errs.push('Code espèce requis');
      if (!isNonEmpty(obj.nom)) errs.push('Nom espèce requis');
      if (obj.germMin !== undefined && !isPercentage(obj.germMin)) errs.push('Germination min doit être entre 0 et 100');
      if (obj.germMax !== undefined && !isPercentage(obj.germMax)) errs.push('Germination max doit être entre 0 et 100');
      if (+obj.germMin > +obj.germMax) errs.push('Germination min doit être ≤ germination max');
      return errs;
    },

    genre(obj) {
      const errs = [];
      if (!isNonEmpty(obj.id)) errs.push('Code genre requis');
      if (!isNonEmpty(obj.nom)) errs.push('Nom du genre requis');
      return errs;
    },

    lot(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeLOT)) errs.push('Code lot requis');
      if (!isNonEmpty(obj.codeEspece)) errs.push('Espèce requise');
      if (obj.poidsInitApres !== undefined && !isPositiveNumber(obj.poidsInitApres)) errs.push('Poids initial invalide');
      if (obj.poidsRestant !== undefined && !isPositiveNumber(obj.poidsRestant)) errs.push('Poids restant invalide');
      if (obj.tauxHygro !== undefined && !isPercentage(obj.tauxHygro)) errs.push('Taux hygro doit être entre 0 et 100');
      if (!isValidDate(obj.dateRecolte)) errs.push('Date récolte invalide (format AAAA-MM-JJ)');
      if (!isValidDate(obj.dateStockage)) errs.push('Date stockage invalide (format AAAA-MM-JJ)');
      return errs;
    },

    essai(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeEssai)) errs.push('Code essai requis');
      if (obj.tauxGermination !== undefined && !isPercentage(obj.tauxGermination)) errs.push('Taux de germination doit être entre 0 et 100');
      if (!isValidDate(obj.dateEssai)) errs.push('Date essai invalide');
      return errs;
    },

    fournisseur(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeFournisseur)) errs.push('Code fournisseur requis');
      if (!isNonEmpty(obj.nom)) errs.push('Nom du fournisseur requis');
      return errs;
    },

    provenance(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeProv)) errs.push('Code provenance requis');
      if (!isNonEmpty(obj.designation)) errs.push('Désignation requise');
      return errs;
    },

    destinataire(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeDest)) errs.push('Code destinataire requis');
      if (!isNonEmpty(obj.nom)) errs.push('Nom requis');
      return errs;
    },

    expedition(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeBordereau)) errs.push('N° bordereau requis');
      if (!isNonEmpty(obj.codeLotExp)) errs.push('Lot expédié requis');
      if (!isPositiveNumber(obj.poidsExp)) errs.push('Poids expédié invalide');
      if (!isValidDate(obj.dateExp)) errs.push('Date expédition invalide');
      return errs;
    },

    reglement(obj) {
      const errs = [];
      if (!isNonEmpty(obj.codeReglement)) errs.push('Code règlement requis');
      if (!isNonEmpty(obj.codeFournisseur)) errs.push('Fournisseur requis');
      if (!isPositiveNumber(obj.montant)) errs.push('Montant invalide (doit être > 0)');
      if (!isValidDate(obj.dateReglement)) errs.push('Date règlement invalide');
      return errs;
    },

    pays(obj) {
      const errs = [];
      if (!isValidCountryCode(obj.codePays)) errs.push('Code pays invalide (2–4 lettres majuscules, ex: SEN)');
      if (!isNonEmpty(obj.nom)) errs.push('Nom du pays requis');
      return errs;
    },
  };

  // ─── Sanitise un objet complet ────────────────────────────────────────────
  function sanitizeObject(obj) {
    const clean = {};
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === 'string') clean[k] = escapeHTML(v.trim());
      else if (typeof v === 'number' || typeof v === 'boolean') clean[k] = v;
      else clean[k] = v;
    }
    return clean;
  }

  // ─── Validation CSV ───────────────────────────────────────────────────────
  function validateCSVFile(file) {
    const errors = [];
    if (!file) { errors.push('Aucun fichier sélectionné'); return errors; }
    const allowedTypes = ['text/csv', 'text/plain', 'application/csv', 'application/vnd.ms-excel'];
    if (!allowedTypes.includes(file.type) && !file.name.match(/\.(csv|txt)$/i)) {
      errors.push('Type de fichier non autorisé. Utilisez uniquement .csv ou .txt');
    }
    if (file.size > 10 * 1024 * 1024) { // 10 Mo max
      errors.push('Fichier trop volumineux (max 10 Mo)');
    }
    return errors;
  }

  // ─── Validation d'une ligne CSV importée ─────────────────────────────────
  function validateCSVRow(row, minCols) {
    if (!Array.isArray(row) || row.length < minCols) return false;
    // Vérifier qu'aucune cellule ne contient de code HTML/script
    for (const cell of row) {
      if (/<script|javascript:|onerror|onload/i.test(String(cell))) return false;
    }
    return true;
  }

  // ─── Rate limiting simple (anti-spam formulaire) ──────────────────────────
  const _submitTimestamps = {};
  function checkRateLimit(formId, limitMs = 1000) {
    const now = Date.now();
    const last = _submitTimestamps[formId] || 0;
    if (now - last < limitMs) return false;
    _submitTimestamps[formId] = now;
    return true;
  }

  // ─── Validation d'un objet avec entité ───────────────────────────────────
  function validate(entityType, obj) {
    // Vérification globale anti-injection
    for (const [key, val] of Object.entries(obj)) {
      if (typeof val === 'string') {
        if (/<|>|javascript:|onerror|onload|eval\(/i.test(val)) {
          return [`Le champ "${key}" contient des caractères ou expressions non autorisés (XSS/Injection bloquée).`];
        }
      }
    }
    
    if (!validators[entityType]) return [];
    return validators[entityType](obj);
  }

  // ─── Export public ────────────────────────────────────────────────────────
  return {
    escapeHTML,
    isNonEmpty,
    isAlphaNum,
    isPositiveNumber,
    isPercentage,
    isValidDate,
    isValidCountryCode,
    validate,
    sanitizeObject,
    validateCSVFile,
    validateCSVRow,
    checkRateLimit,
  };

})();

// Disponible globalement
window.Security = Security;
