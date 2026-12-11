# F04 — Jeton JWT resté valide après déconnexion (/rest/user/logout)

**Risque** : Réutilisation d'un jeton d'authentification après déconnexion (absence de révocation)  
**CWE** : CWE-613 (Durée de vie insuffisante des informations d'authentification)  
**Référentiels** : OWASP Top 10 2025 — A07 Authentication Failures ; OWASP API Top 10 2023 — API2 Broken Authentication ; ASVS 5.0 — V7.4 Session Termination ; WSTG 4.2 — WSTG-SESS-06
**CVSS v3.1** : CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N — **5.4 (Moyen)**  
**Statut** : CONFIRMÉ  
**Preuves** : `audit/evidence/R2_10_jeton_apres_logout.txt`

## Constat
L'endpoint `POST /rest/user/logout` ne met pas le jeton JWT sur liste noire et ne l'invalide pas côté serveur (les JWT sont porteurs et auto-validés par signature). Après déconnexion, le jeton reste utilisable : `GET /api/Users` appelé immédiatement après le logout retourne encore `200` avec la liste des comptes. Toute personne ayant intercepté le jeton (historique proxy, logs, HAR) peut donc continuer d'agir au nom de la victime.

## Étapes de reproduction
1. S'authentifier et noter le jeton `token`.
2. Appeler `POST /rest/user/logout`.
3. Appeler `GET /api/Users` avec le même jeton : la réponse reste `200 OK`.

## Impact
Vol de session prolongé : un attaquant disposant d'un jeton capturé conserve l'accès même après que l'utilisateur s'est déconnecté.

## Remédiation
- Mettre en place une liste de révocation (JWT blocklist) ou réduire drastiquement la durée de vie des jetons (access tokens courts + refresh tokens rotatifs).
- Invalider côté serveur tous les jetons d'un utilisateur lors du changement de mot de passe ou de la déconnexion explicite.

---