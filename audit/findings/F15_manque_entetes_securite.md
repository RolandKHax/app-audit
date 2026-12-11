# F15 — En-têtes de sécurité manquants ou partiels

**Risque** : Exposition à clickjacking, exécution de contenu mixte, absence de transport forcé en HTTPS  
**CWE** : CWE-693 (Mécanisme de protection défaillant)  
**Référentiels** : OWASP Top 10 2025 — A02 Security Misconfiguration ; OWASP API Top 10 2023 — API8 Security Misconfiguration ; ASVS 5.0 — V3.4 Browser Security Mechanism Headers ; WSTG 4.2 — WSTG-CONF-07, WSTG-CONF-02  
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — **5.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T01_en_tetes_page_d_accueil.txt`, `audit/evidence/T01_en_tetes_api_produits.txt` (réponses racines et API)

## Constat
Les réponses racines et API ne comportent pas `Content-Security-Policy` (présent seulement partiellement sur `/profile` : `img-src 'self' ...; script-src 'self' 'unsafe-eval'`), ni `Strict-Transport-Security`, ni `Referrer-Policy`, ni `Cross-Origin-Opener-Policy`, ni `Cross-Origin-Resource-Policy`. Sont présents : `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy: payment=(self)`.

Sur `/metrics`, `/api-docs` et les réponses racines : absence de CSP et HSTS.

## Étapes de reproduction
1. Requête `GET /` et `GET /api/Users`.
2. Vérifier l'absence des en-têtes `Strict-Transport-Security`, `Content-Security-Policy`, `Referrer-Policy`, `COOP`, `CORP`.

## Impact
Clickjacking (atténué partiellement par X-Frame-Options), MIME sniffing (atténué par X-Content-Type-Options), downgrade HTTPS, fuites d'URL via Referer.

## Remédiation
- Déployer une CSP restrictive (`default-src 'self'`, interdiction d'`unsafe-eval` sauf nécessité documentée).
- Ajouter `Strict-Transport-Security` avec `max-age` élevé et `includeSubDomains` (une fois le site servi en HTTPS).
- Ajouter `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`.

---