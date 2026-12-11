# F17 — Endpoints publics exposant des données sensibles

**Risque** : Accès non authentifié à des fichiers, journaux et métriques du serveur  
**CWE** : CWE-200 ; CWE-538 (Insertion d'informations dans un fichier de code)  
**Référentiels** : OWASP Top 10 2025 — A02 Security Misconfiguration ; OWASP API Top 10 2023 — API9 Improper Inventory Management ; ASVS 5.0 — V13.4 Unintended Information Leakage ; WSTG 4.2 — WSTG-CONF-04, WSTG-CONF-05
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — **5.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T08_listing_repertoire_ftp.txt`, `audit/evidence/T08_journaux_exposes.txt`, `audit/evidence/T11_endpoint_metrics.txt`, `audit/evidence/T11_documentation_api.txt` (`/ftp/`, `/support/logs`, `/metrics`, `/api-docs`)

## Constat
Les endpoints suivants sont accessibles sans authentification :
- `GET /ftp/` : listing du répertoire FTP public (fichiers de sauvegarde potentiellement oubliés — défi « Forgotten Developer Backup »).
- `GET /support/logs` : journaux applicatifs publics.
- `GET /metrics` : métriques système exposées.
- `GET /api-docs` : documentation OpenAPI de l'API exposée.
- Les descriptions des 118 défis de l'application sont publiques.

## Étapes de reproduction
1. Accéder sans jeton à `http://127.0.0.1:3000/ftp/`, `/support/logs`, `/metrics`, `/api-docs`.
2. Observer les codes `200` et le contenu exposé.

## Impact
Reconnaissance facilitée (architecture, versions, failles connues via la doc API, fichiers de backup contenant des secrets).

## Remédiation
- Réserver `/metrics`, `/api-docs` et `/support/logs` aux administrateurs authentifiés.
- Supprimer les fichiers de sauvegarde de développeur des répertoires publics (ou les placer hors de la racine web).

---