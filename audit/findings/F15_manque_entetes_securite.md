# F15 — En-têtes de sécurité manquants ou partiels

**Risque** : Exposition à clickjacking, exécution de contenu mixte, absence de transport forcé en HTTPS  
**CWE** : CWE-693 (Mécanisme de protection défaillant)  
**Référentiels** : OWASP Top 10 2025 — A02 Security Misconfiguration ; OWASP API Top 10 2023 — API8 Security Misconfiguration ; ASVS 5.0 — V3.4 Browser Security Mechanism Headers ; WSTG 4.2 — WSTG-CONF-07, WSTG-CONF-02  
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — **5.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T01_en_tetes_page_d_accueil.txt`, `audit/evidence/T01_en_tetes_api_produits.txt` (réponses racines et API)

## Constat
Les réponses HTTP racines et API examinées ne comportent pas `Content-Security-Policy`, `Referrer-Policy`, `Cross-Origin-Opener-Policy` ni `Cross-Origin-Resource-Policy`. Sont présents : `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy: payment=(self)`. Comme les essais ont été effectués sur `http://127.0.0.1:3000`, l'absence de `Strict-Transport-Security` n'est pas retenue comme preuve : HSTS doit être vérifié sur HTTPS.

Sur `/metrics`, `/api-docs` et les réponses racines : absence de CSP et HSTS.

## Étapes de reproduction
1. Requête `GET /` et `GET /api/Users` sur la cible HTTP.
2. Vérifier l'absence de `Content-Security-Policy`, `Referrer-Policy`, `COOP` et `CORP`, et relever les protections présentes.
3. Tester HSTS séparément sur la cible HTTPS, si elle existe.

## Impact
Défense en profondeur limitée pour le contenu et le référent. `X-Frame-Options` et `nosniff` sont présents ; HSTS n'est pas évalué sur le service HTTP testé.

## Remédiation
- Déployer une CSP restrictive (`default-src 'self'`, interdiction d'`unsafe-eval` sauf nécessité documentée).
- Ajouter `Strict-Transport-Security` avec `max-age` élevé et `includeSubDomains` (une fois le site servi en HTTPS).
- Ajouter `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`.

---
