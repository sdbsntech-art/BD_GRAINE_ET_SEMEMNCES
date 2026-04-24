#!/usr/bin/env python3
"""
security_validator.py — Validateur de sécurité pour les exports CSV de PRONASEF
Usage :  python security_validator.py <fichier.csv> <table>

Tables supportées : especes, lots, essais, fournisseurs, provenances,
                    destinataires, expeditions, reglements, pays

Ce script valide, nettoie et génère un rapport de sécurité avant import.
"""

import sys
import csv
import re
import json
import os
import html
from datetime import datetime, date
from pathlib import Path

# ─── Constantes ──────────────────────────────────────────────────────────────
MAX_FILE_SIZE_MB = 10
ALLOWED_EXTENSIONS = {'.csv', '.txt'}
DANGEROUS_PATTERNS = re.compile(
    r'<script|javascript:|onerror\s*=|onload\s*=|vbscript:|data:text/html|expression\s*\(',
    re.IGNORECASE
)
SQL_INJECTION_PATTERNS = re.compile(
    r"(--|;|\bDROP\b|\bDELETE\b|\bUPDATE\b|\bINSERT\b|\bUNION\b|\bSELECT\b|\bEXEC\b)",
    re.IGNORECASE
)

# ─── Schémas de validation par table ─────────────────────────────────────────
SCHEMAS = {
    'especes': {
        'min_cols': 2,
        'required': ['codeespece', 'nom'],
        'columns': ['codeespece', 'nom', 'genre', 'famille', 'semisMin', 'semisMax',
                    'germMin', 'germMax', 'zone', 'nbreGraines', 'traitement'],
    },
    'lots': {
        'min_cols': 4,
        'required': ['codeLOT', 'codeEspece', 'codeFournisseur'],
        'columns': ['codeLOT', 'codeEspece', 'codeFournisseur', 'codeProvenance',
                    'dateRecolte', 'dateStockage', 'poidsInitApres', 'poidsRestant',
                    'tauxHygro', 'lieuStockage', 'prixInitial'],
    },
    'essais': {
        'min_cols': 3,
        'required': ['codeEssai', 'codeLot', 'tauxGermination'],
        'columns': ['codeEssai', 'codeLot', 'dateEssai', 'tauxGermination',
                    'nbrePlantsGramme', 'lieuEssai', 'significatif'],
    },
    'fournisseurs': {
        'min_cols': 2,
        'required': ['codeFournisseur', 'nom'],
        'columns': ['codeFournisseur', 'nom', 'pays', 'adresse', 'telephone', 'fax'],
    },
    'provenances': {
        'min_cols': 2,
        'required': ['codeProv', 'designation'],
        'columns': ['codeProv', 'designation', 'region', 'pays'],
    },
    'destinataires': {
        'min_cols': 2,
        'required': ['codeDest', 'nom'],
        'columns': ['codeDest', 'nom', 'pays', 'adresse', 'telephone', 'fax'],
    },
    'expeditions': {
        'min_cols': 4,
        'required': ['codeBordereau', 'codeLotExp', 'codeDestinataire', 'poidsExp'],
        'columns': ['codeBordereau', 'codeLotExp', 'codeDestinataire',
                    'poidsExp', 'prixExp', 'dateExp'],
    },
    'reglements': {
        'min_cols': 3,
        'required': ['codeReglement', 'codeFournisseur', 'montant'],
        'columns': ['codeReglement', 'codeFournisseur', 'codeLot',
                    'montant', 'dateReglement', 'mode'],
    },
    'pays': {
        'min_cols': 2,
        'required': ['codePays', 'nom'],
        'columns': ['codePays', 'nom', 'region'],
    },
}


# ─── Fonctions de validation ──────────────────────────────────────────────────

def check_xss(value: str) -> bool:
    """Retourne True si la valeur contient du contenu dangereux (XSS)."""
    return bool(DANGEROUS_PATTERNS.search(value))

def check_sqli(value: str) -> bool:
    """Retourne True si la valeur ressemble à une injection SQL."""
    return bool(SQL_INJECTION_PATTERNS.search(value))

def sanitize_value(value: str) -> str:
    """Échappe les caractères HTML et supprime les espaces superflus."""
    return html.escape(str(value).strip())

def validate_date(value: str) -> bool:
    """Valide le format de date AAAA-MM-JJ."""
    if not value:
        return True  # date optionnelle
    try:
        datetime.strptime(value.strip(), '%Y-%m-%d')
        return True
    except ValueError:
        return False

def validate_number(value: str, min_val: float = 0) -> bool:
    """Valide qu'une valeur est un nombre >= min_val."""
    if not value:
        return True
    try:
        return float(value) >= min_val
    except (ValueError, TypeError):
        return False

def validate_percentage(value: str) -> bool:
    """Valide un pourcentage entre 0 et 100."""
    if not value:
        return True
    try:
        v = float(value)
        return 0 <= v <= 100
    except (ValueError, TypeError):
        return False

def validate_country_code(value: str) -> bool:
    """Valide un code pays (2–4 lettres majuscules)."""
    return bool(re.match(r'^[A-Z]{2,4}$', value.strip().upper()))

def validate_row(row: list, table: str, row_num: int) -> tuple[list, list]:
    """
    Valide une ligne CSV selon le schéma de la table.
    Retourne (warnings, errors).
    """
    warnings = []
    errors = []
    schema = SCHEMAS.get(table, {})

    # Nombre de colonnes minimum
    if len(row) < schema.get('min_cols', 1):
        errors.append(f"Ligne {row_num}: trop peu de colonnes ({len(row)} < {schema['min_cols']})")
        return warnings, errors

    # Vérification XSS et injection pour chaque cellule
    for i, cell in enumerate(row):
        if check_xss(cell):
            errors.append(f"Ligne {row_num}, col {i+1}: contenu XSS détecté → '{cell[:60]}'")
        if check_sqli(cell):
            warnings.append(f"Ligne {row_num}, col {i+1}: motif SQL suspect → '{cell[:60]}'")

    # Validations spécifiques par table
    cols = schema.get('columns', [])

    def get_col(name):
        if name in cols:
            idx = cols.index(name)
            return row[idx] if idx < len(row) else ''
        return ''

    if table == 'lots':
        for field in ['poidsInitApres', 'poidsRestant', 'prixInitial']:
            v = get_col(field)
            if v and not validate_number(v, 0):
                errors.append(f"Ligne {row_num}: {field} invalide ('{v}')")
        for field in ['tauxHygro']:
            v = get_col(field)
            if v and not validate_percentage(v):
                errors.append(f"Ligne {row_num}: {field} doit être entre 0 et 100 ('{v}')")
        for field in ['dateRecolte', 'dateStockage']:
            v = get_col(field)
            if v and not validate_date(v):
                warnings.append(f"Ligne {row_num}: {field} format incorrect (attendu AAAA-MM-JJ)")

    elif table == 'essais':
        v = get_col('tauxGermination')
        if v and not validate_percentage(v):
            errors.append(f"Ligne {row_num}: tauxGermination doit être entre 0 et 100 ('{v}')")
        v = get_col('dateEssai')
        if v and not validate_date(v):
            warnings.append(f"Ligne {row_num}: dateEssai format incorrect")

    elif table == 'reglements':
        v = get_col('montant')
        if v and not validate_number(v, 1):
            errors.append(f"Ligne {row_num}: montant doit être > 0 ('{v}')")
        v = get_col('dateReglement')
        if v and not validate_date(v):
            warnings.append(f"Ligne {row_num}: dateReglement format incorrect")

    elif table == 'pays':
        v = get_col('codePays')
        if v and not validate_country_code(v):
            errors.append(f"Ligne {row_num}: codePays invalide ('{v}') — 2-4 lettres majuscules requises")

    elif table == 'expeditions':
        v = get_col('poidsExp')
        if v and not validate_number(v, 0.001):
            errors.append(f"Ligne {row_num}: poidsExp invalide ('{v}')")
        v = get_col('dateExp')
        if v and not validate_date(v):
            warnings.append(f"Ligne {row_num}: dateExp format incorrect")

    return warnings, errors


def validate_file(filepath: str, table: str) -> dict:
    """
    Valide un fichier CSV complet et retourne un rapport.
    """
    report = {
        'file': filepath,
        'table': table,
        'timestamp': datetime.now().isoformat(),
        'status': 'OK',
        'total_rows': 0,
        'valid_rows': 0,
        'warnings': [],
        'errors': [],
        'sanitized_preview': [],
    }

    # ── Vérifications fichier ──
    p = Path(filepath)
    if not p.exists():
        report['errors'].append(f"Fichier introuvable : {filepath}")
        report['status'] = 'FAILED'
        return report

    if p.suffix.lower() not in ALLOWED_EXTENSIONS:
        report['errors'].append(f"Extension non autorisée : {p.suffix}")
        report['status'] = 'FAILED'
        return report

    size_mb = p.stat().st_size / (1024 * 1024)
    if size_mb > MAX_FILE_SIZE_MB:
        report['errors'].append(f"Fichier trop volumineux : {size_mb:.1f} Mo (max {MAX_FILE_SIZE_MB} Mo)")
        report['status'] = 'FAILED'
        return report

    if table not in SCHEMAS:
        report['errors'].append(f"Table inconnue : '{table}'. Tables valides : {', '.join(SCHEMAS)}")
        report['status'] = 'FAILED'
        return report

    # ── Lecture et validation ──
    try:
        with open(filepath, newline='', encoding='utf-8-sig') as f:
            reader = csv.reader(f, delimiter=';')
            rows = list(reader)
    except UnicodeDecodeError:
        try:
            with open(filepath, newline='', encoding='latin-1') as f:
                reader = csv.reader(f, delimiter=';')
                rows = list(reader)
            report['warnings'].append("Encodage Latin-1 détecté (UTF-8 recommandé)")
        except Exception as e:
            report['errors'].append(f"Impossible de lire le fichier : {e}")
            report['status'] = 'FAILED'
            return report

    skip_header = False
    if rows and not rows[0][0].strip()[0:1].isdigit():
        try:
            float(rows[0][0].strip())
        except ValueError:
            skip_header = True
            report['warnings'].append("En-tête de colonne détecté et ignoré")

    data_rows = rows[1:] if skip_header else rows
    report['total_rows'] = len(data_rows)

    seen_keys = set()
    schema = SCHEMAS[table]
    key_col_idx = 0  # première colonne = clé primaire

    for i, row in enumerate(data_rows, start=2 if skip_header else 1):
        row_warnings, row_errors = validate_row(row, table, i)
        report['warnings'].extend(row_warnings)
        report['errors'].extend(row_errors)

        # Doublons de clé primaire
        if row and len(row) > key_col_idx:
            key_val = row[key_col_idx].strip()
            if key_val in seen_keys:
                report['warnings'].append(f"Ligne {i}: clé primaire dupliquée → '{key_val}'")
            seen_keys.add(key_val)

        if not row_errors:
            report['valid_rows'] += 1
            # Prévisualisation sanitisée (5 premières lignes valides)
            if len(report['sanitized_preview']) < 5:
                report['sanitized_preview'].append([sanitize_value(c) for c in row])

    if report['errors']:
        report['status'] = 'ERRORS' if any('invalide' in e or 'XSS' in e for e in report['errors']) else 'WARNINGS'
    elif report['warnings']:
        report['status'] = 'WARNINGS'

    return report


def print_report(report: dict):
    """Affiche le rapport dans le terminal."""
    SEP = '─' * 60
    print(f"\n{SEP}")
    print(f"  PRONASEF — Rapport de validation CSV")
    print(f"  Fichier : {report['file']}")
    print(f"  Table   : {report['table']}")
    print(f"  Date    : {report['timestamp']}")
    print(f"  Statut  : {'✅ OK' if report['status']=='OK' else '⚠️  WARNINGS' if report['status']=='WARNINGS' else '❌ ERREURS'}")
    print(SEP)
    print(f"  Lignes totales  : {report['total_rows']}")
    print(f"  Lignes valides  : {report['valid_rows']}")

    if report['warnings']:
        print(f"\n  ⚠️  AVERTISSEMENTS ({len(report['warnings'])}) :")
        for w in report['warnings'][:20]:
            print(f"    • {w}")
        if len(report['warnings']) > 20:
            print(f"    … et {len(report['warnings'])-20} autres")

    if report['errors']:
        print(f"\n  ❌ ERREURS ({len(report['errors'])}) :")
        for e in report['errors'][:20]:
            print(f"    • {e}")
        if len(report['errors']) > 20:
            print(f"    … et {len(report['errors'])-20} autres")

    if report['sanitized_preview']:
        print(f"\n  📋 Aperçu (5 premières lignes valides, sanitisées) :")
        for row in report['sanitized_preview']:
            print(f"    {' | '.join(row[:6])}")

    print(SEP)

    # Sauvegarde JSON du rapport
    report_path = Path(report['file']).stem + '_rapport.json'
    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"  💾 Rapport JSON enregistré : {report_path}\n")


# ─── Point d'entrée ───────────────────────────────────────────────────────────
if __name__ == '__main__':
    if len(sys.argv) < 3:
        print("Usage : python security_validator.py <fichier.csv> <table>")
        print(f"Tables : {', '.join(SCHEMAS.keys())}")
        sys.exit(1)

    filepath = sys.argv[1]
    table = sys.argv[2].lower()

    report = validate_file(filepath, table)
    print_report(report)

    # Code de sortie : 0=OK, 1=warnings, 2=erreurs
    if report['status'] == 'FAILED' or report['status'] == 'ERRORS':
        sys.exit(2)
    elif report['status'] == 'WARNINGS':
        sys.exit(1)
    else:
        sys.exit(0)
