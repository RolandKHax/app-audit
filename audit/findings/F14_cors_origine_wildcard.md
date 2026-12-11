# F14 — CORS mal configuré : Access-Control-Allow-Origin: *

**Risque** : Tout site tiers peut lire les réponses de l'API depuis le navigateur d'un utilisateur authentifié  
**CWE** : CWE-942 (Permettre à un domaine de confiance de surcharger une confiance inter-domaines) / CWE-346  
**Référentiels** : OWASP Top 10 2025 — A02 Security Misconfiguration ; OWASP API Top 10 2023 — API8 Security Misconfiguration ; ASVS 5.0 — V3.5 Browser Origin Separation ; WSTG 4.2 — WSTG-CLNT-07
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — **5.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T11_cors_api_publique.txt`, `audit/evidence/T11_cors_preflight_login.txt` (`Access-Control-Allow-Origin: *` sur les réponses API)

## Constat
Toutes les réponses API portent l'en-tête `Access-Control-Allow-Origin: *`, permettant à n'importe quel site web d'origine de lire les réponses de l'API dans le navigateur d'un utilisateur connecté (jeton `token` envoyé automatiquement avec les requêtes).

## Étapes de reproduction
1. Depuis une page contrôlée par l'attaquant, effectuer une requête `fetch` vers `http://127.0.0.1:3000/api/Users` avec les cookies de la victime.
2. Observer que la réponse est lisible par le code JavaScript de l'origine tierce grâce à `Access-Control-Allow-Origin: *`.

## Impact
Vol de données via le navigateur d'une victime authentifiée (XSS inter-domaines sans XSS proprement dit, lecture d'API authentifiées).

## Remédiation
- Remplacer `*` par une liste d'origines explicitement autorisées.
- Ne pas envoyer `Access-Control-Allow-Credentials: true` avec `*` (interdit par la spécification).

---