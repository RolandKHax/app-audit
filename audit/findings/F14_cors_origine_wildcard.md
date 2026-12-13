# F14 — CORS mal configuré : Access-Control-Allow-Origin: *

**Risque** : Politique CORS permissive sur une réponse API ; la lecture de données authentifiées n'est pas démontrée par le préflight fourni
**CWE** : CWE-942 (Permettre à un domaine de confiance de surcharger une confiance inter-domaines) / CWE-346  
**Référentiels** : OWASP Top 10 2025 — A02 Security Misconfiguration ; OWASP API Top 10 2023 — API8 Security Misconfiguration ; ASVS 5.0 — V3.5 Browser Origin Separation ; WSTG 4.2 — WSTG-CLNT-07
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N — **5.3 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/T11_cors_api_publique.txt`, `audit/evidence/T11_cors_preflight_login.txt` (`Access-Control-Allow-Origin: *` sur les réponses API)

## Constat
La réponse au préflight `OPTIONS /rest/user/login` affiche `Access-Control-Allow-Origin: *` et autorise plusieurs méthodes ainsi que l'en-tête `content-type`. La capture ne montre pas `Access-Control-Allow-Credentials: true` et ne démontre pas qu'un navigateur tiers puisse lire une réponse authentifiée. Un Bearer n'est pas un cookie automatiquement joint ; le script tiers devrait déjà pouvoir fournir ce jeton, et le préflight montré n'autorise pas `authorization`.

## Étapes de reproduction
1. Rejouer le préflight observé avec `Origin: https://evil.example`.
2. Relever `Access-Control-Allow-Origin: *`, les méthodes et les en-têtes autorisés.
3. Tester séparément l'accès cross-origin à une ressource authentifiée avant d'affirmer une fuite de données ; ce résultat n'est pas établi par cette capture.

## Impact
Une origine quelconque reçoit une autorisation CORS permissive sur cette route. L'impact sur les données authentifiées reste à établir ; ne pas conclure à un vol de données à partir du seul préflight.

## Remédiation
- Remplacer `*` par une liste d'origines explicitement autorisées.
- Ne pas envoyer `Access-Control-Allow-Credentials: true` avec `*` (interdit par la spécification).

---
